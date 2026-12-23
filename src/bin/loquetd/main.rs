//! Le service root de Loquet, démarré à la demande par son socket systemd.

mod access;
mod filter;
mod links;
mod lockdown;
mod network;
mod openings;
mod polkit;
mod store;

use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fs, io,
    net::IpAddr,
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use loquet::protocol::{
    Change, Connection, Group, Lasting, Refusal, RemovedMember, Request, Response, SOCKET_PATH,
    Scope, Status,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::retry_on_intr,
};

use network::Network;
use openings::{Openings, find, now};
use serde::Deserialize;
use store::Store;

/// Un client muet ou trop lent ne doit pas bloquer les suivants.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

/// Sans demande pendant ce délai, on s'arrête. systemd garde le socket ouvert et
/// nous relance à la demande suivante, même arrivée pendant l'arrêt.
const IDLE_TIMEOUT: Timespec = Timespec {
    tv_sec: 30,
    tv_nsec: 0,
};

/// Le temps que `loquetd` démarre et réponde d'abord à quelques clients.
const REFRESH_TIMEOUT: Duration = Duration::from_secs(15);

/// Chacune occupe un fil et un `pkcheck` tant que la personne n'a pas répondu.
const MAX_PENDING_PASSWORDS: usize = 4;

/// Ce que déclare NixOS, et qui ne change pas pendant l'exécution.
#[derive(Deserialize)]
struct Config {
    links: BTreeMap<String, Link>,
    /// Les groupes permanents.
    groups: Vec<Group>,
    /// Le début du nom des chaînes nftables de chaque groupe permanent.
    chains: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Link {
    /// Les adresses de ce PC.
    addresses: Vec<IpAddr>,
    /// La clé publique du serveur.
    public_key: String,
    /// L'adresse ou le nom du serveur, et son port.
    endpoint: String,
}

struct Service {
    config: Config,
    state: Mutex<State>,
    store_file: PathBuf,
    openings_file: PathBuf,
    lockdown_file: PathBuf,
    pending_passwords: AtomicUsize,
}

#[derive(Clone)]
struct State {
    store: Store,
    openings: Openings,
    /// La coupure d'urgence est en cours : il n'y a alors aucune ouverture.
    locked: bool,
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    match arguments.as_slice() {
        [command] if command == "refresh" => refresh(),
        [command] if command == "usable" => print_usable(),
        [command, lockdown_file] if command == "boot" => {
            Ok(lockdown::boot(lockdown_file.as_ref())?)
        }
        [command, config_file] if command == "network-changed" => {
            network_changed(config_file.as_ref())
        }
        [command, config_file] if command == "rules" => {
            print!(
                "{}",
                filter::permanent_rules(&read_config(config_file.as_ref())?)
            );
            Ok(())
        }
        [config_file, store_file] => serve(config_file.as_ref(), store_file.as_ref()),
        _ => Err(
            "usage: loquetd <config> <restricted groups> | rules <config> | refresh \
                  | usable | network-changed <config> | boot <lockdown>"
                .into(),
        ),
    }
}

/// Demande au service en marche de remettre le pare-feu et les liens d'accord.
fn refresh() -> Result<(), Box<dyn Error>> {
    let stream = UnixStream::connect(SOCKET_PATH)?;
    let mut service = Connection::new(stream, REFRESH_TIMEOUT);
    service.send(&Request::Refresh)?;
    match service.receive()? {
        Response::Changed { .. } => Ok(()),
        other => Err(format!("{other:?}").into()),
    }
}

/// Règle les liens si le réseau a changé. Un échec fait réessayer systemd.
fn network_changed(config_file: &Path) -> Result<(), Box<dyn Error>> {
    network::wait_until_quiet(systemd_socket()?)?;
    let network = Network::read(&read_config(config_file)?.links);
    if !network.is_applied() {
        refresh()?;
    }
    if network.is_unreadable() {
        return Err("member addresses stay disabled until the network can be read".into());
    }
    Ok(())
}

/// Recopie les adresses reçues, une par ligne, que le réseau actuel laisse à un lien.
fn print_usable() -> Result<(), Box<dyn Error>> {
    let network = Network::read(&BTreeMap::new());
    for line in io::stdin().lines() {
        let address: IpAddr = line?.parse()?;
        if network.forbids(&address).is_none() {
            println!("{}", links::host_prefix(&address));
        }
    }
    Ok(())
}

fn serve(config_file: &Path, store_file: &Path) -> Result<(), Box<dyn Error>> {
    let openings_file = Path::new(filter::RUNTIME_DIR).join("openings.json");
    let store =
        Store::load(store_file).map_err(|error| format!("{}: {error}", store_file.display()))?;
    let mut openings = match fs::read(&openings_file) {
        Ok(content) => serde_json::from_slice(&content)
            .map_err(|error| format!("{}: {error}", openings_file.display()))?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Openings::default(),
        Err(error) => return Err(error.into()),
    };
    let lockdown_file = store_file.with_file_name("lockdown");
    let locked = lockdown::is_on(&lockdown_file);
    if locked {
        openings.close_all();
        // Le disque était peut-être plein la dernière fois.
        if let Err(error) = lockdown::save(&lockdown_file) {
            eprintln!("cannot save the lockdown: {error}");
        }
    }
    let service = Arc::new(Service {
        config: read_config(config_file)?,
        state: Mutex::new(State {
            store,
            openings,
            locked,
        }),
        store_file: store_file.into(),
        openings_file,
        lockdown_file,
        pending_passwords: AtomicUsize::new(0),
    });
    // Un arrêt brutal ou une nouvelle configuration ont pu laisser un écart.
    if let Response::Refused(refusal) = service.update(|_| Ok(Vec::new())) {
        eprintln!("cannot apply the openings: {refusal:?}");
    }

    let listener = UnixListener::from(systemd_socket()?);
    loop {
        if has_client(&listener)? {
            let (stream, _) = listener.accept()?;
            report(answer(&service, Connection::new(stream, CLIENT_TIMEOUT)));
        } else if service.pending_passwords.load(Ordering::SeqCst) == 0 {
            return Ok(());
        }
    }
}

fn report(result: io::Result<()>) {
    if let Err(error) = result {
        eprintln!("client: {error}");
    }
}

/// Ce que déclare NixOS, écrit par son module.
fn read_config(path: &Path) -> Result<Config, Box<dyn Error>> {
    let config = fs::read(path)
        .and_then(|content| Ok(serde_json::from_slice(&content)?))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(config)
}

/// Attend un client. Faux si personne n'est venu avant [`IDLE_TIMEOUT`].
fn has_client(listener: &UnixListener) -> io::Result<bool> {
    let mut listeners = [PollFd::new(listener, PollFlags::IN)];
    let ready = retry_on_intr(|| poll(&mut listeners, Some(&IDLE_TIMEOUT)))?;
    Ok(ready > 0)
}

fn answer(service: &Arc<Service>, mut client: Connection) -> io::Result<()> {
    let response = match client.receive() {
        Ok(Request::Status) => service.status(),
        // Ajouter un membre attend une personne : sans bloquer les autres clients.
        Ok(Request::Change(change @ Change::MemberAdd { .. })) => {
            return add_member(service, client, change);
        }
        Ok(Request::Change(change)) => service.change(&change, None),
        Ok(Request::Open {
            group,
            scope,
            lasting,
        }) => service.open(&group, &scope, lasting),
        Ok(Request::Close { group, scope }) => service.close(&group, &scope),
        Ok(Request::Lockdown) => service.lockdown(),
        Ok(Request::LiftLockdown) => return lift_lockdown(service, client),
        Ok(Request::Refresh) => service.update(|_| Ok(Vec::new())),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Response::BadRequest,
        Err(error) => return Err(error),
    };
    client.send(&response)
}

fn add_member(service: &Arc<Service>, mut client: Connection, change: Change) -> io::Result<()> {
    let Change::MemberAdd { group, .. } = &change else {
        unreachable!("only called for a new member")
    };
    let group = group.clone();
    // Inutile de demander le mot de passe pour un changement impossible.
    let (possible, group_id) = {
        let store = &service.state().store;
        let possible = store.clone().apply(&change, &service.config.groups);
        (possible, store.group_id(&group))
    };
    if let Err(refusal) = possible {
        return client.send(&Response::Refused(refusal));
    }
    after_password(service, client, polkit::ADD_MEMBER, move |service| {
        // Le mot de passe valait pour le groupe d'alors, pas pour un autre créé
        // depuis sous le même nom.
        service.change(&change, group_id.map(|id| (group.as_str(), id)))
    })
}

fn lift_lockdown(service: &Arc<Service>, mut client: Connection) -> io::Result<()> {
    if !service.state().locked {
        return client.send(&Response::Refused(Refusal::NoLockdown));
    }
    after_password(
        service,
        client,
        polkit::LIFT_LOCKDOWN,
        Service::lift_lockdown,
    )
}

/// Répond après avoir demandé le mot de passe, sans bloquer les autres clients.
fn after_password(
    service: &Arc<Service>,
    mut client: Connection,
    action: &'static str,
    then: impl FnOnce(&Service) -> Response + Send + 'static,
) -> io::Result<()> {
    if service.pending_passwords.load(Ordering::SeqCst) >= MAX_PENDING_PASSWORDS {
        return client.send(&Response::Refused(Refusal::Busy));
    }
    let caller = polkit::caller(client.stream())?;

    service.pending_passwords.fetch_add(1, Ordering::SeqCst);
    let service = Arc::clone(service);
    thread::spawn(move || {
        let response = match caller.may(action, client.stream()) {
            Ok(true) => then(&service),
            Ok(false) => Response::Refused(Refusal::NotAuthorized),
            Err(error) => {
                eprintln!("pkcheck: {error}");
                Response::Refused(Refusal::NotAuthorized)
            }
        };
        client.restart_timeout(CLIENT_TIMEOUT);
        report(client.send(&response));
        service.pending_passwords.fetch_sub(1, Ordering::SeqCst);
    });
    Ok(())
}

impl Service {
    fn state(&self) -> MutexGuard<'_, State> {
        // L'état n'est remplacé qu'entier : il reste juste après une panique.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Les groupes limités, puis ceux de NixOS.
    fn groups(&self, store: &Store) -> Vec<Group> {
        // Sans choix du propriétaire, un lien seul ne laisse aucun doute.
        let mut links = self.config.links.keys();
        let only_link = links.next().filter(|_| links.next().is_none());
        let mut groups: Vec<Group> = store.groups().collect();
        for group in &mut groups {
            if group.link.is_none() {
                group.link = only_link.cloned();
            }
        }
        groups.extend(self.config.groups.iter().cloned());
        groups
    }

    fn status(&self) -> Response {
        let state = self.state();
        let (store, openings, locked) = (&state.store, &state.openings, state.locked);
        let mut groups = self.groups(store);
        let now = now();
        for group in &mut groups {
            group.openings = openings.describe(group, now);
            group.active =
                !locked && (!openings.is_restricted_now(group) || !group.openings.is_empty());
        }
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        let conflicts = Network::read(&self.config.links).conflicts(&groups);
        Response::Status(Status {
            lockdown: locked,
            groups,
            conflicts,
        })
    }

    fn open(&self, name: &str, scope: &Scope, lasting: Lasting) -> Response {
        self.update(|state| {
            if state.locked {
                return Err(Refusal::Lockdown);
            }
            let (store, openings) = (&mut state.store, &mut state.openings);
            let groups = self.groups(store);
            let group = find(&groups, name).ok_or_else(|| Refusal::UnknownGroup(name.into()))?;
            if let Some(link) = &group.link {
                self.check_link(link)?;
            }
            openings.open(group, scope.clone(), lasting, now())?;
            Ok(Vec::new())
        })
    }

    fn close(&self, name: &str, scope: &Scope) -> Response {
        self.update(|state| {
            let (store, openings) = (&mut state.store, &mut state.openings);
            let groups = self.groups(store);
            let group = find(&groups, name).ok_or_else(|| Refusal::UnknownGroup(name.into()))?;
            openings.close(group, scope)?;
            Ok(Vec::new())
        })
    }

    /// Chaque étape est tentée même si une autre échoue, et rien n'est annulé.
    fn lockdown(&self) -> Response {
        let mut state = self.state();
        state.locked = true;
        state.openings.close_all();
        let cut = lockdown::cut(&self.config.links);
        let saved = lockdown::save(&self.lockdown_file);
        // Oublie aussi les ouvertures dans les fichiers et sur les liens.
        if let Err(error) = self.enforce(&state) {
            eprintln!("cannot forget the openings: {error}");
        }
        match (cut, saved) {
            (Err(error), _) => {
                eprintln!("cannot apply the lockdown: {error}");
                Response::Refused(Refusal::LockdownFailed(error.to_string()))
            }
            (Ok(()), saved) => Response::LockedDown {
                not_saved: saved
                    .err()
                    .map(|error| format!("{}: {error}", self.lockdown_file.display())),
            },
        }
    }

    fn lift_lockdown(&self) -> Response {
        self.update(|state| {
            if !state.locked {
                return Err(Refusal::NoLockdown);
            }
            // Avant de rendre les groupes : sinon la coupure reviendrait plus tard.
            lockdown::forget(&self.lockdown_file).map_err(|error| {
                Refusal::SaveFailed(format!("{}: {error}", self.lockdown_file.display()))
            })?;
            state.locked = false;
            Ok(Vec::new())
        })
    }

    /// `expected` : le nom et le numéro d'un groupe qui doit être encore le même.
    fn change(&self, change: &Change, expected: Option<(&str, u64)>) -> Response {
        self.update(|state| {
            let (store, openings) = (&mut state.store, &mut state.openings);
            if let Some((name, id)) = expected
                && store.group_id(name) != Some(id)
            {
                return Err(Refusal::GroupReplaced(name.to_owned()));
            }
            let removed = store.apply(change, &self.config.groups)?;
            match change {
                Change::GroupLink { link, .. } => self.check_link(link)?,
                Change::DeviceAdd { addresses, .. } => {
                    let network = Network::read(&self.config.links);
                    for address in addresses {
                        if let Some(kind) = network.forbids(address) {
                            return Err(Refusal::AddressConflict(*address, kind));
                        }
                    }
                }
                Change::GroupRename { group, new_name } => openings.rename(group, new_name),
                _ => {}
            }
            Ok(removed)
        })
    }

    fn check_link(&self, name: &str) -> Result<(), Refusal> {
        if self.config.links.contains_key(name) {
            Ok(())
        } else {
            Err(Refusal::UnknownLink(name.to_owned()))
        }
    }

    /// Tout ou rien : la mémoire ne change que si le pare-feu et le disque ont changé.
    fn update(
        &self,
        change: impl FnOnce(&mut State) -> Result<Vec<RemovedMember>, Refusal>,
    ) -> Response {
        let mut state = self.state();
        let mut changed = state.clone();
        let removed = match change(&mut changed) {
            Ok(removed) => removed,
            Err(refusal) => return Response::Refused(refusal),
        };
        changed.openings.prune(&self.groups(&changed.store), now());

        // Fermer doit marcher même avec un disque plein.
        let must_save = changed.store != state.store;
        let applied = self
            .enforce(&changed)
            .map_err(|error| Refusal::FilterFailed(error.to_string()))
            .and_then(|()| match must_save {
                true => changed.store.save(&self.store_file).map_err(|error| {
                    Refusal::SaveFailed(format!("{}: {error}", self.store_file.display()))
                }),
                false => Ok(()),
            });
        if let Err(refusal) = applied {
            eprintln!("cannot apply the change: {refusal:?}");
            if let Err(error) = self.enforce(&state) {
                eprintln!("cannot go back to the previous state: {error}");
            }
            if state.locked
                && let Err(error) = lockdown::save(&self.lockdown_file)
            {
                eprintln!("cannot save the lockdown: {error}");
            }
            return Response::Refused(refusal);
        }
        *state = changed;
        Response::Changed { removed }
    }

    /// Fait suivre le pare-feu et les liens.
    fn enforce(&self, state: &State) -> io::Result<()> {
        let (store, openings) = (&state.store, &state.openings);
        if self.config.links.is_empty() {
            return lockdown::write_rules(state.locked);
        }
        filter::replace_file(&self.openings_file, &serde_json::to_vec(openings)?)?;
        let network = Network::read(&self.config.links);
        let mut groups = self.groups(store);
        network.keep_usable(&mut groups);
        filter::enforce(&self.config, &groups, openings, state.locked)?;
        // Le filtrage est en place : un lien en panne ne doit pas empêcher de fermer.
        let updated = links::update(&self.config, &groups, openings);
        if let Err(error) = updated.and_then(|()| network.remember()) {
            eprintln!("links: {error}");
        }
        Ok(())
    }
}

/// Le socket que systemd a ouvert pour nous (voir `sd_listen_fds(3)`).
fn systemd_socket() -> Result<OwnedFd, Box<dyn Error>> {
    const FIRST_FD: i32 = 3;

    let is_for_us = env::var("LISTEN_PID").is_ok_and(|pid| pid == process::id().to_string());
    if !is_for_us || env::var("LISTEN_FDS").as_deref() != Ok("1") {
        return Err("loquetd must be started by its systemd socket".into());
    }
    // SAFETY: systemd nous donne ce descripteur, et rien d'autre ne l'utilise.
    Ok(unsafe { OwnedFd::from_raw_fd(FIRST_FD) })
}
