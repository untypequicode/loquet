//! Le service root de Loquet, démarré à la demande par son socket systemd.

mod access;
mod approval;
mod declared;
mod filter;
mod links;
mod lockdown;
mod network;
mod openings;
mod polkit;
mod ports;
mod services;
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
    Change, Connection, Direction, Group, Lasting, Refusal, RemovedMember, Request, Response,
    SOCKET_PATH, Scope, Status,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::retry_on_intr,
};

use access::incoming_ports;
use approval::{Approval, Snapshot};
use declared::Declared;
use network::Network;
use openings::{Openings, find, now};
use serde::Deserialize;
use services::Catalog;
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

/// Le temps que le client prépare de quoi demander le mot de passe.
const READY_TIMEOUT: Duration = Duration::from_secs(15);

/// La configuration telle que l'écrit NixOS.
#[derive(Deserialize)]
struct ConfigFile {
    links: BTreeMap<String, Link>,
    chains: BTreeMap<String, String>,
    #[serde(flatten)]
    declared: Declared,
}

/// Ce que déclare NixOS, et qui ne change pas pendant l'exécution.
struct Config {
    links: BTreeMap<String, Link>,
    /// Les groupes permanents.
    groups: Vec<Group>,
    /// Le début du nom des chaînes nftables de chaque groupe permanent.
    chains: BTreeMap<String, String>,
    /// Les services de Loquet et de NixOS.
    services: Catalog,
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
    let config: ConfigFile = fs::read(path)
        .and_then(|content| Ok(serde_json::from_slice(&content)?))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let (groups, services) = config
        .declared
        .resolve()
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(Config {
        links: config.links,
        groups,
        chains: config.chains,
        services,
    })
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
        Ok(Request::Services) => {
            let catalog = service.state().store.catalog(&service.config.services);
            Response::Services(catalog.all().cloned().collect())
        }
        Ok(request @ (Request::Change(_) | Request::Open { .. } | Request::LiftLockdown)) => {
            match service.request(&request, &Approval::default()) {
                Ok(response) => response,
                Err(needed) => return ask_password(service, client, request, needed),
            }
        }
        Ok(Request::Close { group, scope }) => service.close(&group, &scope),
        Ok(Request::Lockdown) => service.lockdown(),
        Ok(Request::Refresh) => service.update(|_| Ok(Vec::new())),
        Ok(Request::ReadyForPassword) => Response::BadRequest,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Response::BadRequest,
        Err(error) => return Err(error),
    };
    client.send(&response)
}

/// Demande le mot de passe, sans bloquer les autres clients pendant l'attente.
fn ask_password(
    service: &Arc<Service>,
    mut client: Connection,
    request: Request,
    needed: Box<Approval>,
) -> io::Result<()> {
    if service.pending_passwords.load(Ordering::SeqCst) >= MAX_PENDING_PASSWORDS {
        return client.send(&Response::Refused(Refusal::Busy));
    }
    let caller = polkit::caller(client.stream())?;

    service.pending_passwords.fetch_add(1, Ordering::SeqCst);
    let service = Arc::clone(service);
    thread::spawn(move || {
        let mut approve = || {
            client.send(&Response::PasswordNeeded {
                sensitive: needed.sensitive.clone(),
            })?;
            client.restart_timeout(READY_TIMEOUT);
            let response = match client.receive()? {
                Request::ReadyForPassword => match caller.may(needed.action(), client.stream()) {
                    Ok(true) => service.request_approved(&request, &needed),
                    Ok(false) => Response::Refused(Refusal::NotAuthorized),
                    Err(error) => {
                        eprintln!("pkcheck: {error}");
                        Response::Refused(Refusal::NotAuthorized)
                    }
                },
                _ => Response::BadRequest,
            };
            client.restart_timeout(CLIENT_TIMEOUT);
            client.send(&response)
        };
        report(approve());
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
        let catalog = store.catalog(&self.config.services);
        for group in &mut groups {
            catalog.fill(group);
        }
        groups
    }

    fn status(&self) -> Response {
        let state = self.state();
        let (store, openings, locked) = (&state.store, &state.openings, state.locked);
        let mut groups = self.groups(store);
        let catalog = store.catalog(&self.config.services);
        let now = now();
        for group in &mut groups {
            group.openings = openings.describe(group, now);
            group.sensitive = catalog.sensitive_names(&incoming_ports(group, &Scope::default()));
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

    /// Fait ce qui est demandé, ou rend ce que le mot de passe doit encore approuver.
    fn request(&self, request: &Request, approved: &Approval) -> Result<Response, Box<Approval>> {
        let mut missing = None;
        let mut sensitive = Vec::new();
        let response = self.update(|state| {
            // Une ouverture expirée ne donne ni ne coûte plus rien.
            state.openings.prune(&self.groups(&state.store), now());
            let before = state.clone();
            let removed = match request {
                Request::Change(change) => self.change(state, change)?,
                Request::Open {
                    group,
                    scope,
                    lasting,
                } => self.open(state, group, scope, *lasting)?,
                Request::LiftLockdown if !state.locked => return Err(Refusal::NoLockdown),
                Request::LiftLockdown => {
                    state.locked = false;
                    Vec::new()
                }
                _ => unreachable!("only called for what may need the password"),
            };

            let (before, after) = (self.snapshot(&before), self.snapshot(state));
            let mut needed = Approval::needed(request, &before, &after, now())?;
            if let Request::Change(Change::MemberAdd { group, .. }) = request {
                needed.new_member_in = Some((group.clone(), state.store.group_id(group)));
            }
            if !approved.covers(&needed) {
                missing = Some(Box::new(needed));
                return Err(Refusal::NotAuthorized);
            }
            if matches!(request, Request::LiftLockdown) {
                // Avant de rendre les groupes : sinon la coupure reviendrait plus tard.
                lockdown::forget(&self.lockdown_file).map_err(|error| {
                    Refusal::SaveFailed(format!("{}: {error}", self.lockdown_file.display()))
                })?;
            }
            if let Request::Change(change) = request {
                sensitive = sensitive_additions(change, &after.catalog);
            }
            Ok(removed)
        });
        match (missing, response) {
            (Some(needed), _) => Err(needed),
            (None, Response::Changed { removed, .. }) => {
                Ok(Response::Changed { removed, sensitive })
            }
            (None, response) => Ok(response),
        }
    }

    /// Le mot de passe valait pour la demande d'alors. Si elle ouvre davantage
    /// maintenant, il ne suffit plus.
    fn request_approved(&self, request: &Request, approved: &Approval) -> Response {
        self.request(request, approved).unwrap_or_else(|needed| {
            Response::Refused(match needed.new_member_in {
                // Un autre groupe créé depuis sous le même nom.
                Some(group) if approved.new_member_in.as_ref() != Some(&group) => {
                    Refusal::GroupReplaced(group.0)
                }
                _ => Refusal::ChangedWhileWaiting,
            })
        })
    }

    fn snapshot<'a>(&self, state: &'a State) -> Snapshot<'a> {
        Snapshot {
            groups: self.groups(&state.store),
            openings: &state.openings,
            catalog: state.store.catalog(&self.config.services),
        }
    }

    fn open(
        &self,
        state: &mut State,
        name: &str,
        scope: &Scope,
        lasting: Lasting,
    ) -> Result<Vec<RemovedMember>, Refusal> {
        if state.locked {
            return Err(Refusal::Lockdown);
        }
        let (store, openings) = (&state.store, &mut state.openings);
        let groups = self.groups(store);
        let group = find(&groups, name).ok_or_else(|| Refusal::UnknownGroup(name.into()))?;
        if let Some(link) = &group.link {
            self.check_link(link)?;
        }
        openings.open(group, scope.clone(), lasting, now())?;
        Ok(Vec::new())
    }

    fn close(&self, name: &str, scope: &Scope) -> Response {
        self.update(|state| {
            let (store, openings) = (&state.store, &mut state.openings);
            let groups = self.groups(store);
            let group = find(&groups, name).ok_or_else(|| Refusal::UnknownGroup(name.into()))?;
            openings.close(group, scope, &store.catalog(&self.config.services))?;
            Ok(Vec::new())
        })
    }

    fn change(&self, state: &mut State, change: &Change) -> Result<Vec<RemovedMember>, Refusal> {
        let (store, openings) = (&mut state.store, &mut state.openings);
        let removed = store.apply(change, &self.config.groups, &self.config.services)?;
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
    }

    fn check_link(&self, name: &str) -> Result<(), Refusal> {
        if self.config.links.contains_key(name) {
            Ok(())
        } else {
            Err(Refusal::UnknownLink(name.to_owned()))
        }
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
        let groups = self.groups(&changed.store);
        let sensitive = changed
            .store
            .catalog(&self.config.services)
            .sensitive_ports();
        changed.openings.prune(&groups, now());
        changed
            .openings
            .shorten_sensitive(&groups, &sensitive, now());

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
        Response::Changed {
            removed,
            sensitive: Vec::new(),
        }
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

/// Les services sensibles contenus dans ce que la personne vient d'ajouter, même si
/// rien n'est encore ouvert.
fn sensitive_additions(change: &Change, catalog: &Catalog) -> Vec<String> {
    let mut ports = match change {
        Change::PermissionAdd(permission) if permission.direction == Direction::Incoming => {
            catalog.select(permission).unwrap_or_default()
        }
        Change::ServiceAdd { service, .. } => catalog.ports(service),
        _ => return Vec::new(),
    };
    catalog.fill_ports(&mut ports);
    catalog.sensitive_names(&ports)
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
