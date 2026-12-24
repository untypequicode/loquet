//! Le service root de Loquet, démarré à la demande par son socket systemd.

mod access;
mod approval;
mod away;
mod check;
mod declared;
mod devices;
mod export;
mod filter;
mod imports;
mod links;
mod listening;
mod lockdown;
mod names;
mod network;
mod openings;
mod own_devices;
mod polkit;
mod ports;
mod published;
mod services;
mod shared;
mod store;
mod tailscale;
mod tunnel;
mod vpn;
mod watch;

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    error::Error,
    fs::{self, File},
    io,
    net::IpAddr,
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use loquet::{
    check::Question,
    protocol::{
        Change, ConflictKind, Connection, Direction, Group, Lasting, LinkInfo,
        OPENINGS_CHANGED_PATH, Refusal, RemovedMember, Request, Response, SOCKET_PATH, Scope,
        SensitivePermission, Status, TunnelState,
    },
    wireguard::{WireguardConfig, link_name},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::retry_on_intr,
};

use access::{Via, incoming_ports};
use approval::{Approval, Snapshot};
use declared::Declared;
use network::Network;
use openings::{Openings, find, is_declared_twice, now};
use own_devices::DeclaredDevice;
use polkit::{Action, Answer};
use serde::Deserialize;
use services::Catalog;
use shared::Shared;
use store::Store;
use tunnel::Tunnel;
use watch::DnsManager;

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

/// Au-delà, un client attend la fin d'un autre.
const MAX_CLIENTS: usize = 64;

/// Le temps qu'une coupure d'urgence oublie les ouvertures, avant de répondre sans l'attendre.
const FORGETS_WITHIN: Duration = Duration::from_millis(1500);

/// Le temps que le client prépare de quoi demander le mot de passe.
const READY_TIMEOUT: Duration = Duration::from_secs(15);

/// La configuration telle que l'écrit NixOS.
#[derive(Deserialize)]
struct ConfigFile {
    links: BTreeMap<String, Link>,
    own_devices: Vec<DeclaredDevice>,
    chains: BTreeMap<String, String>,
    tailscale: Option<String>,
    hosts: PathBuf,
    primaries: BTreeMap<String, String>,
    dns_manager: Option<DnsManager>,
    #[serde(flatten)]
    declared: Declared,
}

/// Ce que déclare NixOS, et qui ne change pas pendant l'exécution.
#[derive(Clone)]
struct Config {
    links: BTreeMap<String, Link>,
    /// Mes PC joints par WireGuard.
    own_devices: Vec<DeclaredDevice>,
    /// Les groupes permanents.
    groups: Vec<Group>,
    /// Le début du nom des chaînes nftables de chaque groupe permanent.
    chains: BTreeMap<String, String>,
    /// L'interface de Tailscale, s'il est là, et ceux de Mes PC qu'il connaît.
    tailscale: Option<String>,
    /// Les adresses de ce PC sur Tailscale, si un autre compte y partage un appareil.
    tailscale_addresses: Vec<IpAddr>,
    /// Les hôtes déclarés dans NixOS, au format de `/etc/hosts`.
    hosts: PathBuf,
    /// Les appareils principaux choisis dans NixOS, par membre.
    primaries: BTreeMap<String, String>,
    /// Le programme qui tient le DNS de ce PC, s'il y en a un que Loquet connaît.
    dns_manager: Option<DnsManager>,
    /// Les services de Loquet et de NixOS.
    services: Catalog,
}

#[derive(Clone, Deserialize)]
struct Link {
    /// Les adresses de ce PC.
    addresses: Vec<IpAddr>,
    /// La clé publique du serveur.
    public_key: String,
    /// L'adresse ou le nom du serveur, et son port. Absent s'il se connecte à ce PC.
    endpoint: Option<String>,
    listen_port: Option<u16>,
    /// Faux si c'est au propriétaire de le démarrer et de l'arrêter.
    auto_start: bool,
    full_tunnel: tunnel::Options,
    /// Le réseau loin duquel Loquet le démarre.
    start_away_from: Option<away::Home>,
}

impl Config {
    /// Ajoute les liens importés à ceux de NixOS, et ce que Tailscale dit de ce PC.
    fn with_imported(mut self, store: &Store) -> Self {
        let imported = store.links().iter();
        self.links
            .extend(imported.map(|(name, link)| (name.clone(), link.into())));
        self.tailscale_addresses = Shared::load().pc;
        self
    }

    /// Sans choix du propriétaire, un lien seul ne laisse aucun doute.
    fn only_link(&self, store: &Store) -> Option<String> {
        let links: BTreeSet<&String> = self.links.keys().chain(store.links().keys()).collect();
        let mut links = links.into_iter();
        links.next().filter(|_| links.next().is_none()).cloned()
    }

    /// Les groupes limités, puis ceux de NixOS.
    fn groups(&self, store: &Store) -> Vec<Group> {
        let only_link = self.only_link(store);
        let mut groups: Vec<Group> = store.groups().collect();
        for group in &mut groups {
            if group.link.is_none() {
                let tailscale = self.tailscale.as_ref();
                let tailscale = tailscale.filter(|_| shared::has_tailscale(group));
                group.link = only_link.as_ref().or(tailscale).cloned();
            }
        }
        Shared::load().fill(&mut groups);
        groups.extend(self.groups.iter().cloned());
        let catalog = store.catalog(&self.services);
        for group in &mut groups {
            catalog.fill(group);
        }
        groups
    }

    /// L'interface d'un lien, et les adresses de ce PC dessus.
    fn interface(&self, via: &Via) -> Option<(&str, &[IpAddr])> {
        match via {
            Via::Wireguard(name) => {
                let (name, link) = self.links.get_key_value(name)?;
                Some((name, &link.addresses))
            }
            Via::Tailscale => Some((self.tailscale.as_deref()?, &self.tailscale_addresses)),
        }
    }

    fn interfaces(&self) -> impl Iterator<Item = &String> {
        self.links.keys().chain(&self.tailscale)
    }
}

struct Service {
    config: Config,
    state: Mutex<State>,
    store_file: PathBuf,
    openings_file: PathBuf,
    lockdown_file: PathBuf,
    pending_passwords: AtomicUsize,
    /// Les demandes en cours, chacune dans son fil.
    clients: AtomicUsize,
    /// Une coupure d'urgence demandée, que `state` ne dit peut-être pas encore. Gardé pendant
    /// chaque changement du pare-feu : aucun ne peut rendre ce qui vient d'être coupé.
    is_cut: Mutex<bool>,
    /// Un seul changement du tunnel complet à la fois.
    changes_tunnel: AtomicBool,
}

#[derive(Clone)]
struct State {
    store: Store,
    openings: Openings,
    /// La coupure d'urgence est en cours : il n'y a alors aucune ouverture.
    locked: bool,
    /// Le tunnel complet demandé. La coupure d'urgence n'y touche pas.
    tunnel: Option<Tunnel>,
}

/// Ce que donne une demande, avant qu'elle ne prenne effet.
struct Attempt {
    removed: Vec<RemovedMember>,
    /// Ce que le mot de passe doit approuver.
    needed: Approval,
    /// Les services sensibles que contient ce qui est ajouté.
    added: Vec<String>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    match arguments.as_slice() {
        [command] if command == "refresh" => refresh(),
        [command] if command == "restore-own-devices" => own_devices::restore(),
        [command] if command == "follow-own-devices" => own_devices::follow(),
        [command] if command == "withdraw-shared-devices" => shared::withdraw(),
        [command, config_file, store_file, link] if command == "usable" => {
            let link = link.to_str().ok_or("unknown link")?;
            print_usable(&read_config(config_file.as_ref())?, store_file.as_ref(), link)
        }
        [command, lockdown_file] if command == "boot" => {
            Ok(lockdown::boot(lockdown_file.as_ref())?)
        }
        [command, config_file, store_file] if command == "network-changed" => {
            network_changed(config_file.as_ref(), store_file.as_ref())
        }
        [command, config_file] if command == "rules" => {
            print!(
                "{}",
                filter::permanent_rules(&read_config(config_file.as_ref())?)
            );
            Ok(())
        }
        [command, config_file, store_file] if command == "write-hosts" => {
            names::write_at_boot(&read_config(config_file.as_ref())?, store_file.as_ref())
        }
        [command, config_file, store_file, link] if command == "up" => {
            let link = link.to_str().ok_or("unknown link")?;
            imports::up(&read_config(config_file.as_ref())?, store_file.as_ref(), link)
        }
        [command, config_file, store_file] if command == "watch-tunnel" => {
            watch::watch(config_file.as_ref(), store_file.as_ref())
        }
        [command, config_file] if command == "restore-dns" => {
            watch::restore_dns(config_file.as_ref())
        }
        [command, config_file, store_file] if command == "forget-tunnel" => {
            vpn::forget(config_file.as_ref(), store_file.as_ref())
        }
        [config_file, store_file] => serve(config_file.as_ref(), store_file.as_ref()),
        _ => Err(
            "usage: loquetd <config> <restricted groups> | rules <config> | refresh \
                   | restore-own-devices | follow-own-devices | withdraw-shared-devices \
                   | usable <config> <restricted groups> <link> | network-changed <config> <restricted groups> \
                  | write-hosts <config> <restricted groups> \
                  | up <config> <restricted groups> <link> | boot <lockdown> \
                  | watch-tunnel <config> <restricted groups> | restore-dns <config> \
                  | forget-tunnel <config> <restricted groups>"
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
fn network_changed(config_file: &Path, store_file: &Path) -> Result<(), Box<dyn Error>> {
    network::wait_until_quiet(systemd_socket()?)?;
    let (config, store) = (read_config(config_file)?, Store::load(store_file)?);
    let tunnel = Tunnel::load()?;
    let moved = away::follow(&config, tunnel.as_ref());
    let network = Network::read(&config, &store);
    let is_applied = network.is_applied()
        && tunnel::is_applied(&config.with_imported(&store), &network, tunnel.as_ref())?;
    // Même si le lien n'a pas suivi : le reste ne doit pas attendre.
    if !is_applied || !matches!(moved, Ok(false)) {
        refresh()?;
    }
    moved?;
    if network.is_unreadable() {
        return Err("member addresses stay disabled until the network can be read".into());
    }
    Ok(())
}

/// Recopie les adresses reçues, une par ligne, que le réseau actuel laisse à un lien de
/// NixOS.
fn print_usable(config: &Config, store_file: &Path, link: &str) -> Result<(), Box<dyn Error>> {
    let network = Network::read(config, &Store::load_or_empty(store_file));
    for line in io::stdin().lines() {
        let address: IpAddr = line?.parse()?;
        let is_own_device = config.own_devices.iter().any(|own| own.has(link, &address));
        let conflict = match is_own_device {
            true => network.forbids_own_device(link, &address),
            false => network.forbids(Some(link), &address),
        };
        if conflict.is_none() {
            println!("{}", links::host_prefix(&address));
        }
    }
    Ok(())
}

fn serve(config_file: &Path, store_file: &Path) -> Result<(), Box<dyn Error>> {
    let openings_file = Path::new(filter::RUNTIME_DIR).join("openings.json");
    let store =
        Store::load(store_file).map_err(|error| format!("{}: {error}", store_file.display()))?;
    imports::forget_unused_secrets(store_file, store.links());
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
            tunnel: Tunnel::load()?,
        }),
        store_file: store_file.into(),
        openings_file,
        lockdown_file,
        pending_passwords: AtomicUsize::new(0),
        clients: AtomicUsize::new(0),
        is_cut: Mutex::new(false),
        changes_tunnel: AtomicBool::new(false),
    });
    // Un arrêt brutal ou une nouvelle configuration ont pu laisser un écart.
    if let Response::Refused(refusal) = service.update(|_| Ok(Vec::new())) {
        eprintln!("cannot apply the openings: {refusal:?}");
    }

    let listener = UnixListener::from(systemd_socket()?);
    loop {
        if has_client(&listener)? {
            let (stream, _) = listener.accept()?;
            let service = Arc::clone(&service);
            // Un client lent, ou une demande qui dure, ne doit pas retarder la coupure
            // d'urgence.
            let is_busy = service.clients.load(Ordering::SeqCst) >= MAX_CLIENTS;
            let work = move || {
                let _counted = Counted::new(&service.clients);
                report(answer(&service, Connection::new(stream, CLIENT_TIMEOUT)));
            };
            if is_busy {
                work();
            } else {
                thread::spawn(work);
            }
        } else if service.clients.load(Ordering::SeqCst) == 0 {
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
        own_devices: config.own_devices,
        groups,
        chains: config.chains,
        tailscale: config.tailscale,
        tailscale_addresses: Vec::new(),
        hosts: config.hosts,
        primaries: config.primaries,
        dns_manager: config.dns_manager,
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
            Response::Services(catalog.entries(&service.config.services))
        }
        Ok(Request::Links) => service.links(),
        Ok(Request::Preview(change)) => service.preview(change),
        Ok(
            mut request @ (Request::Change(_)
            | Request::Open { .. }
            | Request::Extend { .. }
            | Request::Import { .. }
            | Request::LinkRemove { .. }
            | Request::LiftLockdown),
        ) => {
            service.name_opening(&mut request);
            name_shared_device(&mut request);
            match service.request(&request, &Approval::default()) {
                Ok(response) => response,
                Err(needed) => return approve(service, &mut client, &request, &needed),
            }
        }
        Ok(request @ (Request::VpnOn { .. } | Request::VpnOff)) => {
            return vpn::answer(service, &mut client, &request);
        }
        Ok(Request::Check(question)) => service.check(&question),
        Ok(Request::Close { group, scope }) => service.close(&group, &scope),
        Ok(Request::Lockdown) => lock_down(service),
        Ok(Request::Export { group }) => service.export(&group),
        Ok(Request::Refresh) => {
            let response = service.update(|_| Ok(Vec::new()));
            // Le réseau a pu changer, et avec lui les conflits d'adresses.
            signal_change();
            response
        }
        Ok(Request::ReadyForPassword) => Response::BadRequest,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Response::BadRequest,
        Err(error) => return Err(error),
    };
    // Chiffrer la clé d'un lien, ou régler un tunnel complet, a pu prendre du temps.
    client.restart_timeout(CLIENT_TIMEOUT);
    client.send(&response)
}

/// Coupe, puis laisse un court instant au reste : la réponse ne doit pas attendre une autre
/// demande en cours.
fn lock_down(service: &Arc<Service>) -> Response {
    let response = service.cut();
    let (done, is_done) = mpsc::channel();
    let service = Arc::clone(service);
    // Déjà compté : loquetd ne s'arrête pas avant la fin.
    service.clients.fetch_add(1, Ordering::SeqCst);
    thread::spawn(move || {
        service.forget_openings();
        _ = done.send(());
        service.clients.fetch_sub(1, Ordering::SeqCst);
    });
    _ = is_done.recv_timeout(FORGETS_WITHIN);
    response
}

/// Demande le mot de passe, puis fait ce qui a été demandé.
fn approve(
    service: &Service,
    client: &mut Connection,
    request: &Request,
    needed: &Approval,
) -> io::Result<()> {
    let response = match service.ask_password(client, needed.action(), &needed.sensitive)? {
        Ok(()) => service.request_approved(request, needed),
        Err(refusal) => Response::Refused(refusal),
    };
    client.restart_timeout(CLIENT_TIMEOUT);
    client.send(&response)
}

/// Compte une demande en cours, même si elle panique : loquetd s'arrête quand il n'y en a
/// plus.
struct Counted<'a>(&'a AtomicUsize);

impl<'a> Counted<'a> {
    fn new(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Service {
    /// Demande le mot de passe au nom de ce client. `sensitive` : ce qu'il faut lui montrer.
    fn ask_password(
        &self,
        client: &mut Connection,
        action: Action,
        sensitive: &[String],
    ) -> io::Result<Result<(), Refusal>> {
        let waiting = Counted::new(&self.pending_passwords);
        if waiting.0.load(Ordering::SeqCst) > MAX_PENDING_PASSWORDS {
            return Ok(Err(Refusal::Busy));
        }
        let caller = polkit::caller(client.stream())?;
        client.send(&Response::PasswordNeeded {
            sensitive: sensitive.to_vec(),
        })?;
        client.restart_timeout(READY_TIMEOUT);
        let Request::ReadyForPassword = client.receive()? else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let answer = caller.may(action, client.stream());
        client.restart_timeout(CLIENT_TIMEOUT);
        Ok(match answer {
            Ok(Answer::Approved) => Ok(()),
            Ok(Answer::Refused) => Err(Refusal::NotAuthorized),
            Ok(Answer::NoAgent) => Err(Refusal::NoAgent),
            Err(error) => {
                eprintln!("pkcheck: {error}");
                Err(Refusal::NotAuthorized)
            }
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // L'état n'est remplacé qu'entier : il reste juste après une panique.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn config(&self, store: &Store) -> Config {
        self.config.clone().with_imported(store)
    }

    fn groups(&self, store: &Store) -> Vec<Group> {
        self.config.groups(store)
    }

    fn status(&self) -> Response {
        let full_tunnel = self.full_tunnel();
        let state = self.state();
        let locked = state.locked || *self.is_cut();
        let (store, openings) = (&state.store, &state.openings);
        let mut groups = self.groups(store);
        let catalog = store.catalog(&self.config.services);
        let now = now();
        for group in &mut groups {
            group.openings = openings.describe(group, now);
            group.sensitive = catalog.sensitive_names(&incoming_ports(group, &Scope::default()));
            group.sensitive_permissions = sensitive_permissions(group, &catalog);
            group.active =
                !locked && (!openings.is_restricted_now(group) || !group.openings.is_empty());
        }
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        let own_devices = own_devices::status(&self.config);
        let network = Network::read(&self.config, store);
        let conflicts = network.conflicts(&groups, &self.config.own_devices);
        let names = names::list(&self.config, store, &network).unwrap_or_else(|error| {
            eprintln!("cannot list the names: {error}");
            Vec::new()
        });
        let links = &self.config(store).links;
        Response::Status(Status {
            full_tunnel,
            full_tunnel_links: links
                .iter()
                .filter(|(_, link)| link.full_tunnel.allow)
                .map(|(name, _)| name.clone())
                .collect(),
            away_links: away::status(&self.config),
            shared_devices: Shared::load().unattached(&mut groups),
            own_devices,
            lockdown: locked,
            groups,
            conflicts,
            names,
        })
    }

    fn links(&self) -> Response {
        let current = self.full_tunnel();
        let config = self.config(&self.state().store);
        let links = config.links.clone().into_iter();
        Response::Links(
            links
                .map(|(name, link)| LinkInfo {
                    full_tunnel: link.full_tunnel.allow.then(|| {
                        let current = current.as_ref().filter(|current| current.link == name);
                        let state = current.map_or(TunnelState::Off, |current| current.state);
                        tunnel::describe(&config, &name, &link, state)
                    }),
                    in_nixos: self.config.links.contains_key(&name),
                    addresses: link.addresses,
                    endpoint: link.endpoint,
                    listen_port: link.listen_port,
                    name,
                })
                .collect(),
        )
    }

    fn check(&self, question: &Question) -> Response {
        let State {
            store,
            mut openings,
            locked,
            ..
        } = self.state().clone();
        let groups = self.groups(&store);
        openings.prune(&groups, now());
        check::check(
            &self.config(&store),
            &store,
            &groups,
            &openings,
            locked,
            question,
        )
        .map_or_else(Response::Refused, Response::Check)
    }

    fn export(&self, name: &str) -> Response {
        let store = &self.state().store;
        match export::export(&self.groups(store), name, &self.config, store) {
            Ok(export) => Response::Export(Box::new(export)),
            Err(refusal) => Response::Refused(refusal),
        }
    }

    /// Fait ce qui est demandé, ou rend ce que le mot de passe doit encore approuver.
    fn request(&self, request: &Request, approved: &Approval) -> Result<Response, Box<Approval>> {
        let mut missing = None;
        let mut sensitive = Vec::new();
        let response = self.update(|state| {
            let Attempt {
                removed,
                needed,
                added,
            } = self.attempt(state, request)?;
            if !approved.covers(&needed) {
                missing = Some(Box::new(needed));
                return Err(Refusal::NotAuthorized);
            }
            if matches!(request, Request::LiftLockdown) {
                *self.is_cut() = false;
                // Avant de rendre les groupes : sinon la coupure reviendrait plus tard.
                lockdown::forget(&self.lockdown_file).map_err(|error| {
                    Refusal::SaveFailed(format!("{}: {error}", self.lockdown_file.display()))
                })?;
            }
            sensitive = added;
            Ok(removed)
        });
        if let Request::Import { .. } | Request::LinkRemove { .. } = request {
            // Le lien retiré, ou la clé d'un import qui n'a pas abouti.
            imports::forget_unused_secrets(&self.store_file, self.state().store.links());
        }
        if let (Request::LinkRemove { link }, Response::Changed { .. }) = (request, &response) {
            // Le filtrage ne connaît déjà plus ce lien : tout y est bloqué.
            if let Err(error) = links::stop(link) {
                eprintln!("{link}: {error}");
            }
        }
        match (missing, response) {
            (Some(needed), _) => Err(needed),
            (None, Response::Changed { removed, .. }) => {
                Ok(Response::Changed { removed, sensitive })
            }
            (None, response) => Ok(response),
        }
    }

    /// Fait ce qui est demandé dans `state` seulement.
    fn attempt(&self, state: &mut State, request: &Request) -> Result<Attempt, Refusal> {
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
            Request::Extend {
                group,
                scope,
                seconds,
                opening,
            } => self.extend(state, group, scope, *seconds, *opening)?,
            Request::Import { link, config } => self.import(state, link, config)?,
            Request::LinkRemove { link } => self.remove_link(state, link)?,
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
        let added = match request {
            Request::Change(change) => sensitive_additions(change, &after.catalog),
            _ => Vec::new(),
        };
        Ok(Attempt {
            removed,
            needed,
            added,
        })
    }

    /// Le même calcul que pour le vrai changement, sur une copie de l'état.
    fn preview(&self, change: Change) -> Response {
        let mut state = self.state().clone();
        match self.attempt(&mut state, &Request::Change(change)) {
            Ok(Attempt { needed, added, .. }) => {
                let password = !Approval::default().covers(&needed);
                let mut sensitive = added;
                for name in needed.sensitive {
                    if !sensitive.contains(&name) {
                        sensitive.push(name);
                    }
                }
                Response::Preview {
                    sensitive,
                    password,
                }
            }
            Err(refusal) => Response::Refused(refusal),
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

    /// L'ouverture à prolonger est celle d'avant l'attente du mot de passe, même si une
    /// autre la remplace entre-temps.
    fn name_opening(&self, request: &mut Request) {
        if let Request::Extend {
            group,
            scope,
            opening: opening @ None,
            ..
        } = request
        {
            *opening = self.state().openings.id(group, scope);
        }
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
        if let Some(link) = &group.link
            && group.link != self.config.tailscale
        {
            self.check_link(store, link)?;
        }
        openings.open(group, scope.clone(), lasting, now())?;
        Ok(Vec::new())
    }

    fn extend(
        &self,
        state: &mut State,
        name: &str,
        scope: &Scope,
        seconds: u64,
        opening: Option<u64>,
    ) -> Result<Vec<RemovedMember>, Refusal> {
        // Avant de chercher l'ouverture : la coupure les a toutes fermées.
        if state.locked {
            return Err(Refusal::Lockdown);
        }
        let (store, openings) = (&state.store, &mut state.openings);
        let groups = self.groups(store);
        let group = find(&groups, name).ok_or_else(|| Refusal::UnknownGroup(name.into()))?;
        openings.extend(group, scope, opening, seconds, now())?;
        Ok(Vec::new())
    }

    fn close(&self, name: &str, scope: &Scope) -> Response {
        self.update(|state| {
            let (store, openings) = (&state.store, &mut state.openings);
            let groups = self.groups(store);
            let group = find(&groups, name).ok_or_else(|| Refusal::UnknownGroup(name.into()))?;
            if is_declared_twice(&groups, group) {
                return Err(Refusal::DeclaredTwice(name.to_owned()));
            }
            openings.close(group, scope, &store.catalog(&self.config.services))?;
            Ok(Vec::new())
        })
    }

    fn change(&self, state: &mut State, change: &Change) -> Result<Vec<RemovedMember>, Refusal> {
        let before = state.store.clone();
        let (store, openings) = (&mut state.store, &mut state.openings);
        let removed = store.apply(change, &self.config.groups, &self.config.services)?;
        match change {
            Change::GroupLink { link, .. } => {
                self.check_link(store, link)?;
                self.check_addresses(store, change)?;
            }
            Change::DeviceAdd { .. } | Change::MemberAdd { .. } => {
                self.check_addresses(store, change)?;
            }
            Change::GroupRename { group, new_name } => openings.rename(group, new_name),
            Change::GroupRemove { group } => openings.forget(group),
            _ => {}
        }
        names::check(&self.config, &before, store, change)?;
        Ok(removed)
    }

    /// Refuse une adresse qu'un lien ne doit pas prendre. Choisir un lien, ou ajouter un
    /// membre qui a déjà ses appareils, peut aussi faire passer un lien dans lui-même.
    fn check_addresses(&self, store: &Store, change: &Change) -> Result<(), Refusal> {
        let network = Network::read(&self.config, store);
        let groups = self.groups(store);
        for group in groups.iter().filter(|group| !group.permanent) {
            for member in &group.members {
                let addresses = member.devices.iter().flat_map(|device| &device.addresses);
                for address in addresses {
                    let (is_concerned, is_new) = match change {
                        Change::DeviceAdd {
                            member: name,
                            addresses,
                            ..
                        } => (*name == member.name && addresses.contains(address), true),
                        Change::MemberAdd {
                            group: into,
                            member: name,
                        } => (*into == group.name && *name == member.name, false),
                        Change::GroupLink { group: name, .. } => (*name == group.name, false),
                        _ => (false, false),
                    };
                    if is_concerned
                        && let Some(kind) = network.forbids(group.link.as_deref(), address)
                        && (is_new || kind == ConflictKind::WireguardServer)
                    {
                        return Err(Refusal::AddressConflict(*address, kind));
                    }
                }
            }
        }
        Ok(())
    }

    fn import(
        &self,
        State { store, .. }: &mut State,
        link: &str,
        config: &WireguardConfig,
    ) -> Result<Vec<RemovedMember>, Refusal> {
        // `loquet` l'a déjà vérifié, avec une explication.
        if link_name(link).as_deref() != Some(link) {
            return Err(Refusal::InvalidName(link.to_owned()));
        }
        if store.links().contains_key(link) {
            return Err(Refusal::LinkExists(link.to_owned()));
        }
        imports::save_secrets(&self.store_file, link, config)
            .map_err(|error| Refusal::SaveFailed(error.to_string()))?;
        store.add_link(link.to_owned(), config.into(), self.config.only_link(store));
        Ok(Vec::new())
    }

    fn remove_link(
        &self,
        State {
            store,
            openings,
            tunnel,
            ..
        }: &mut State,
        link: &str,
    ) -> Result<Vec<RemovedMember>, Refusal> {
        if self.config.links.contains_key(link) {
            return Err(Refusal::PermanentLink(link.to_owned()));
        }
        self.check_link(store, link)?;
        // Internet resterait bloqué, sans lien pour le rendre.
        if tunnel.as_ref().is_some_and(|tunnel| tunnel.link == link) {
            return Err(Refusal::LinkIsTunnel(link.to_owned()));
        }
        // Sinon, le prochain lien les reprendrait ouverts.
        let catalog = store.catalog(&self.config.services);
        for group in self.groups(store) {
            if group.link.as_deref() == Some(link) {
                openings.close(&group, &Scope::default(), &catalog)?;
            }
        }
        store.remove_link(link);
        Ok(Vec::new())
    }

    fn check_link(&self, store: &Store, name: &str) -> Result<(), Refusal> {
        if self.config.links.contains_key(name) || store.links().contains_key(name) {
            Ok(())
        } else {
            Err(Refusal::UnknownLink(name.to_owned()))
        }
    }

    fn is_cut(&self) -> MutexGuard<'_, bool> {
        self.is_cut.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Coupe tout de suite, sans attendre une autre demande en cours. Chaque étape est tentée
    /// même si une autre échoue, et rien n'est annulé.
    fn cut(&self) -> Response {
        let cut = {
            let mut is_cut = self.is_cut();
            *is_cut = true;
            lockdown::cut(self.config.interfaces())
        };
        let saved = lockdown::save(&self.lockdown_file);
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

    /// Oublie aussi les ouvertures, en mémoire, dans les fichiers et sur les liens.
    fn forget_openings(&self) {
        let mut state = self.state();
        // Levée entre-temps, avec le mot de passe.
        if !*self.is_cut() {
            return;
        }
        state.locked = true;
        state.openings.close_all();
        // Une levée en cours a pu effacer la note.
        if let Err(error) = lockdown::save(&self.lockdown_file) {
            eprintln!("cannot save the lockdown: {error}");
        }
        if let Err(error) = self.enforce(&state) {
            eprintln!("cannot forget the openings: {error}");
        }
        signal_change();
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
        if must_save || changed.openings != state.openings || changed.locked != state.locked {
            signal_change();
        }
        *state = changed;
        Response::Changed {
            removed,
            sensitive: Vec::new(),
        }
    }

    /// Fait suivre le pare-feu, les liens et le tunnel complet.
    fn enforce(&self, state: &State) -> io::Result<()> {
        // Un tunnel en panne ne doit pas empêcher de fermer.
        if let Err(error) = self.enforce_all(state, false)? {
            eprintln!("full tunnel: {error}");
        }
        Ok(())
    }

    /// Le second résultat est celui du tunnel complet. `is_new_tunnel` : on vient de le
    /// demander.
    fn enforce_all(&self, state: &State, is_new_tunnel: bool) -> io::Result<io::Result<()>> {
        let (store, openings) = (&state.store, &state.openings);
        filter::replace_file(&self.openings_file, &serde_json::to_vec(openings)?)?;
        let mut config = self.config(store);
        let network = Network::read(&self.config, store);
        let mut groups = self.groups(store);
        network.keep_usable(&mut groups);
        for device in &mut config.own_devices {
            let link = &device.link;
            device
                .addresses
                .retain(|address| network.forbids_own_device(link, address).is_none());
        }
        {
            let is_cut = self.is_cut();
            filter::enforce(&config, &groups, openings, state.locked || *is_cut)?;
        }
        // Le filtrage est en place : un lien en panne ne doit pas empêcher de fermer.
        let tunnel = state.tunnel.as_ref();
        let updated = links::update(&config, &groups, openings, tunnel);
        if let Err(error) = updated.and_then(|()| network.remember()) {
            eprintln!("links: {error}");
        }
        if let Err(error) = names::write(&self.config, store, &network, tunnel) {
            eprintln!("names: {error}");
        }
        let applied = tunnel::apply(&config, &network, tunnel, is_new_tunnel);
        // Pendant `loquet vpn`, c'est lui qui le lance et l'arrête.
        if tunnel.is_some() && !self.changes_tunnel.load(Ordering::SeqCst) {
            return Ok(applied.and(tunnel::follow(true)));
        }
        Ok(applied)
    }
}

/// L'appareil Tailscale à associer est celui d'avant l'attente du mot de passe, même si un
/// autre prend son nom ou son adresse entre-temps.
fn name_shared_device(request: &mut Request) {
    if let Request::Change(Change::DeviceAttach { shared, .. }) = request
        && let Ok(found) = Shared::load().find(shared)
    {
        shared.clone_from(&found.id);
    }
}

fn sensitive_permissions(group: &Group, catalog: &Catalog) -> Vec<SensitivePermission> {
    let permissions = group.permissions().into_iter();
    permissions
        .map(|scope| SensitivePermission {
            services: catalog.sensitive_names(&incoming_ports(group, &scope)),
            scope,
        })
        .filter(|permission| !permission.services.is_empty())
        .collect()
}

/// Fait relire l'état par l'interface et `loquet notify`. Personne n'est peut-être là pour
/// l'entendre : un échec n'annule rien.
fn signal_change() {
    if let Err(error) = File::options().write(true).open(OPENINGS_CHANGED_PATH) {
        eprintln!("{OPENINGS_CHANGED_PATH}: {error}");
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
