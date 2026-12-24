//! Les partages : un fichier ou un dossier servi par `loquet`, et l'ouverture qui mène à
//! son port.
//!
//! Le serveur tourne sous le compte du propriétaire. `loquetd` vérifie que c'est bien lui qui
//! écoute, ouvre son port aux seuls destinataires, et ferme ce port à tous les autres, même
//! si une autorisation le leur donnerait. Il reste fermé tant que le serveur n'a pas fini.

use std::{fs, net::IpAddr, path::Path, time::Duration};

use loquet::{
    check::Question,
    protocol::{
        Access, Connection, Direction, Group, MAX_SECONDS, PortRange, Ports, Protocol, Reach,
        Reader, Recipient, Refusal, Response, Scope, Share, Target,
    },
    url,
};
use rustix::{io::Errno, net::sockopt::socket_peercred, process};
use serde::{Deserialize, Serialize};

use crate::{
    Config, Service,
    access::{Grant, Via, grants},
    filter,
    listening::Listening,
    network::Network,
    openings::now,
    own_devices::OwnDevices,
    ports::{common, is_empty, single},
};

/// N'importe quel programme du compte peut en demander.
const MAX_SHARES: usize = 32;

/// Le plus long chemin que Linux accepte.
const MAX_PATH: usize = 4096;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Shares {
    list: Vec<Kept>,
    last_number: u64,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Kept {
    /// Voir [`Share::number`].
    number: u64,
    /// Voir [`Share::opening`].
    opening: u64,
    with: Recipient,
    path: String,
    is_folder: bool,
    port: u16,
    /// L'échéance, sur l'horloge de [`now`].
    until: Duration,
    given: Duration,
    /// Celles de ce PC où `loquetd` a vérifié qu'il écoute : le port n'est ouvert que là.
    addresses: Vec<IpAddr>,
    server: Server,
    /// Terminé, mais son serveur tourne encore : le port reste fermé à tous.
    ended: bool,
}

/// Le programme qui sert le partage.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Server {
    pid: i32,
    /// Quand il a démarré : un numéro peut resservir.
    started: Option<String>,
}

/// Une demande de partage, faite par son serveur.
pub struct Asked {
    pub with: Recipient,
    pub path: String,
    pub is_folder: bool,
    pub port: u16,
    pub addresses: Vec<IpAddr>,
    pub seconds: u64,
}

impl Server {
    fn new(pid: i32) -> Self {
        let started = started(pid);
        Self { pid, started }
    }

    fn is_alive(&self) -> bool {
        let pid = process::Pid::from_raw(self.pid);
        let exists = pid.is_some_and(|pid| process::test_kill_process(pid) != Err(Errno::SRCH));
        exists && (self.started.is_none() || started(self.pid) == self.started)
    }
}

/// Le 22e champ de `/proc/<pid>/stat`. Le 2e, le nom du programme, peut contenir des espaces.
fn started(pid: i32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, after) = stat.rsplit_once(')')?;
    after.split_whitespace().nth(19).map(str::to_owned)
}

/// Par où un partage est joint : les adresses de ce PC, et celles de chaque destinataire.
#[derive(Default)]
struct Reached {
    own: Vec<IpAddr>,
    readers: Vec<Reader>,
}

impl Reached {
    /// Une adresse de ce PC ne sert que si quelqu'un peut la joindre.
    fn add(&mut self, own: &[IpAddr], name: &str, devices: &[IpAddr]) {
        for address in own {
            let mut devices = devices.iter();
            if devices.any(|device| device.is_ipv6() == address.is_ipv6())
                && !self.own.contains(address)
            {
                self.own.push(*address);
            }
        }
        if devices.is_empty() {
            return;
        }
        let known = self.readers.iter().position(|reader| reader.name == name);
        let known = known.unwrap_or_else(|| {
            self.readers.push(Reader {
                name: name.to_owned(),
                addresses: Vec::new(),
            });
            self.readers.len() - 1
        });
        let addresses = &mut self.readers[known].addresses;
        for device in devices {
            if !addresses.contains(device) {
                addresses.push(*device);
            }
        }
    }
}

/// `config` et `groups` : sans les adresses désactivées.
fn reached(config: &Config, groups: &[Group], with: &Recipient) -> Reached {
    let mut reached = Reached::default();
    for group in groups.iter().filter(|group| concerns(group, with)) {
        for member in &group.members {
            if matches!(with, Recipient::Member(name) if *name != member.name) {
                continue;
            }
            let only = Group {
                members: vec![member.clone()],
                ..group.clone()
            };
            for grant in port_grants(only, 0, None) {
                if let Some((_, own)) = config.interface(&grant.via) {
                    reached.add(own, &member.name, &grant.devices);
                }
            }
        }
    }
    if with.is_own() {
        let is_wanted = |name: &str| match with {
            Recipient::OwnDevice(wanted) => name.eq_ignore_ascii_case(wanted),
            _ => true,
        };
        let declared = config.own_devices.iter();
        for device in declared.filter(|device| is_wanted(&device.name)) {
            let via = Via::Wireguard(device.link.clone());
            if let Some((_, own)) = config.interface(&via) {
                reached.add(own, &device.name, &device.addresses);
            }
        }
        let known = on_tailscale(config);
        let known_devices = known.devices.iter();
        for device in known_devices.filter(|device| is_wanted(&device.name)) {
            reached.add(&known.pc, &device.name, &device.addresses);
        }
    }
    reached
}

/// Ce que Tailscale dit de Mes PC, s'il est là.
fn on_tailscale(config: &Config) -> OwnDevices {
    if config.tailscale.is_none() {
        return OwnDevices::default();
    }
    OwnDevices::load().unwrap_or_else(|error| {
        eprintln!("own devices: {error}");
        OwnDevices::default()
    })
}

/// Vrai si ce groupe contient des destinataires.
fn concerns(group: &Group, with: &Recipient) -> bool {
    match with {
        Recipient::OwnDevices | Recipient::OwnDevice(_) => false,
        Recipient::Member(name) => group.members.iter().any(|member| member.name == *name),
        Recipient::Group(name) => group.name == *name,
    }
}

/// Ce port, et rien d'autre, pour les membres concernés. Rien pour Mes PC, qui joignent déjà
/// tout.
fn member_grants(
    groups: &[Group],
    with: &Recipient,
    port: u16,
    until: Option<Duration>,
) -> Vec<Grant> {
    let concerned = groups.iter().filter(|group| concerns(group, with));
    concerned
        .flat_map(|group| {
            let mut only = group.clone();
            if let Recipient::Member(name) = with {
                only.members.retain(|member| member.name == *name);
            }
            port_grants(only, port, until)
        })
        .collect()
}

/// Ce port, pour tous les membres de ce groupe, quelles que soient ses autorisations.
fn port_grants(mut group: Group, port: u16, until: Option<Duration>) -> Vec<Grant> {
    let range = PortRange {
        from: port,
        to: port,
    };
    group.incoming = Access::Only(single(Protocol::Tcp, &range));
    group.outgoing = Access::Only(Ports::default());
    for member in &mut group.members {
        (member.incoming, member.outgoing) = Default::default();
    }
    let scope = Scope {
        member: None,
        permission: Some(Reach {
            direction: Direction::Incoming,
            target: Target::Ports(Protocol::Tcp, range),
        }),
    };
    grants(&group, &scope, until)
}

fn exists(groups: &[Group], with: &Recipient) -> bool {
    with.is_own() || groups.iter().any(|group| concerns(group, with))
}

/// La même configuration, comme si ce PC n'avait que ces adresses.
fn only_at(config: &Config, addresses: &[IpAddr]) -> Config {
    let mut only = config.clone();
    let links = only.links.values_mut().map(|link| &mut link.addresses);
    for own in links.chain([&mut only.tailscale_addresses]) {
        own.retain(|address| addresses.contains(address));
    }
    only
}

impl Shares {
    /// Termine ce qui a expiré, ou dont le destinataire n'existe plus, et oublie ceux dont le
    /// serveur ne tourne plus.
    pub fn prune(&mut self, groups: &[Group], now: Duration) {
        for share in &mut self.list {
            share.ended |= share.until <= now || !exists(groups, &share.with);
        }
        self.list.retain(|share| share.server.is_alive());
    }

    /// Ceux qui durent encore.
    fn current(&self) -> impl Iterator<Item = &Kept> {
        self.list.iter().filter(|share| !share.ended)
    }

    /// Ce que donnent les partages en cours.
    pub fn grants(&self, groups: &[Group]) -> Vec<Grant> {
        self.current()
            .flat_map(|share| member_grants(groups, &share.with, share.port, Some(share.until)))
            .collect()
    }

    /// Ce que donne le partage qui tient ce port. Rien s'il n'y en a pas : les autorisations
    /// décident alors.
    pub fn on_port(&self, port: u16, groups: &[Group]) -> Option<Vec<Grant>> {
        let share = self.list.iter().find(|share| share.port == port)?;
        Some(if share.ended {
            Vec::new()
        } else {
            member_grants(groups, &share.with, port, Some(share.until))
        })
    }

    /// Les règles des partages : leurs destinataires, puis plus personne sur leur port.
    /// `config` et `groups` : sans les adresses désactivées.
    pub fn rules(&self, config: &Config, groups: &[Group]) -> String {
        let [mut incoming, mut outgoing, mut elsewhere] = [const { String::new() }; 3];
        for share in &self.list {
            if !share.ended {
                let until = Some(share.until);
                let grants = member_grants(groups, &share.with, share.port, until);
                // Une adresse arrivée depuis reste fermée : un autre programme peut y écouter.
                let config = only_at(config, &share.addresses);
                for (suffix, rules) in filter::CHAINS {
                    match suffix {
                        "in" => incoming += &rules(&config, &grants),
                        "out" => outgoing += &rules(&config, &grants),
                        // Un partage n'est jamais dans un conteneur.
                        _ => {}
                    }
                }
            }
            let own = &share.addresses;
            let port = share.port;
            for family in ["ip", "ip6"] {
                let Some(own) = filter::addresses(own, family) else {
                    continue;
                };
                incoming += &format!("{family} daddr {own} tcp dport {port} drop\n");
                outgoing += &format!("{family} saddr {own} tcp sport {port} drop\n");
                // Le réseau local peut envoyer un paquet à l'adresse d'un lien.
                elsewhere +=
                    &format!("iifname != \"lo\" {family} daddr {own} tcp dport {port} drop\n");
            }
        }
        filter::block("shares_in", &incoming)
            + &filter::block("shares_out", &outgoing)
            + &filter::block("shares_elsewhere", &elsewhere)
    }

    /// Au format de `status`. `is_cut` : une coupure d'urgence est en cours.
    pub fn describe(
        &self,
        config: &Config,
        groups: &[Group],
        now: Duration,
        is_cut: bool,
    ) -> Vec<Share> {
        let shares = self.current().filter(|share| share.server.is_alive());
        shares
            .filter_map(|share| {
                let left = share
                    .until
                    .checked_sub(now)
                    .filter(|left| !left.is_zero())?;
                let reached = reached(config, groups, &share.with);
                let (mut served, to_serve): (Vec<IpAddr>, Vec<IpAddr>) = reached
                    .own
                    .iter()
                    .partition(|own| share.addresses.contains(own));
                // Le lien n'a plus d'adresse en ce moment.
                if served.is_empty() {
                    served.clone_from(&share.addresses);
                }
                let name = Path::new(&share.path).file_name()?.to_str()?;
                let file = (!share.is_folder).then_some(name);
                let urls = served.iter();
                let urls = urls.map(|own| url::of(&url::host(own), share.port, file));
                Some(Share {
                    number: share.number,
                    opening: share.opening,
                    with: share.with.clone(),
                    path: share.path.clone(),
                    is_folder: share.is_folder,
                    port: share.port,
                    seconds_left: left.as_secs() + u64::from(left.subsec_nanos() > 0),
                    seconds_given: share.given.as_secs(),
                    active: !is_cut || share.with.is_own(),
                    urls: urls.collect(),
                    by_name: host_name().map(|host| url::of(&host, share.port, file)),
                    addresses: served,
                    to_serve,
                    readers: reached.readers,
                    tailscale_name: on_tailscale(config).pc_name,
                })
            })
            .collect()
    }

    fn get(&mut self, number: u64) -> Result<&mut Kept, Refusal> {
        let mut shares = self.list.iter_mut().filter(|share| !share.ended);
        let share = shares.find(|share| share.number == number);
        share.ok_or(Refusal::UnknownShare(number))
    }

    /// Vrai si c'est bien le serveur de ce partage qui parle.
    fn is_served_by(&self, number: u64, pid: i32) -> bool {
        let mut shares = self.current().filter(|share| share.number == number);
        shares.any(|share| share.server.pid == pid && share.server.is_alive())
    }

    fn stop(&mut self, number: u64) -> Result<(), Refusal> {
        self.get(number)?.ended = true;
        Ok(())
    }

    /// `opening` et `expected` : le numéro qu'aura l'échéance, et celui qu'elle doit encore
    /// porter.
    fn extend(
        &mut self,
        number: u64,
        expected: Option<u64>,
        opening: u64,
        seconds: u64,
        now: Duration,
    ) -> Result<(), Refusal> {
        let share = self.get(number)?;
        if share.until <= now || expected.is_some_and(|expected| expected != share.opening) {
            return Err(Refusal::NotOpen);
        }
        let longest = now + Duration::from_secs(MAX_SECONDS);
        let until = share.until.saturating_add(Duration::from_secs(seconds));
        share.until = until.min(longest);
        share.given = share.until - now;
        share.opening = opening;
        Ok(())
    }

    /// Fermer un groupe ou un membre termine les partages faits avec lui, comme ses
    /// ouvertures.
    pub fn close_with(&mut self, group: &Group, member: Option<&str>) -> Result<(), Refusal> {
        let is_in = |name: &str| group.members.iter().any(|member| member.name == name);
        let with_group =
            |share: &Kept| matches!(&share.with, Recipient::Group(name) if *name == group.name);
        if member.is_some() && self.current().any(with_group) {
            return Err(Refusal::SharedWithGroup(group.name.clone()));
        }
        for share in &mut self.list {
            share.ended |= match (member, &share.with) {
                (Some(member), Recipient::Member(name)) => name == member,
                (None, Recipient::Member(name)) => is_in(name),
                _ => with_group(share),
            };
        }
        Ok(())
    }

    /// Un autre groupe du même nom ne doit pas en hériter.
    pub fn forget(&mut self, group: &str) {
        for share in &mut self.list {
            share.ended |= matches!(&share.with, Recipient::Group(name) if name == group);
        }
    }

    pub fn rename(&mut self, group: &str, new_name: &str) {
        for share in &mut self.list {
            if let Recipient::Group(name) = &mut share.with
                && name == group
            {
                new_name.clone_into(name);
            }
        }
    }
}

/// Le nom de ce PC, s'il peut servir de nom simple chez quelqu'un d'autre.
fn host_name() -> Option<String> {
    let name = fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    let name = name.trim().split('.').next()?.to_ascii_lowercase();
    let is_valid = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    (is_valid && !name.is_empty() && name != "localhost").then_some(name)
}

impl Service {
    /// La configuration et les groupes, sans les adresses désactivées.
    fn usable(&self, store: &crate::Store) -> (Config, Vec<Group>) {
        let mut groups = self.groups(store);
        Network::read(&self.config, store).keep_usable(&mut groups);
        (self.config(store), groups)
    }

    pub fn shares(&self) -> Vec<Share> {
        let state = self.state();
        let is_cut = state.locked || *self.is_cut();
        let (config, groups) = self.usable(&state.store);
        let shares = &state.openings.shares;
        shares.describe(&config, &groups, now(), is_cut)
    }

    /// Où le serveur d'un partage doit écouter.
    pub fn share_way(&self, with: &Recipient) -> Response {
        let state = self.state();
        let is_cut = state.locked || *self.is_cut();
        if is_cut && !with.is_own() {
            return Response::Refused(Refusal::Lockdown);
        }
        let (config, groups) = self.usable(&state.store);
        if !exists(&groups, with) {
            return Response::Refused(unknown(with));
        }
        let reached = reached(&config, &groups, with);
        if reached.own.is_empty() {
            return Response::Refused(Refusal::NobodyToShareWith);
        }
        let catalog = state.store.catalog(&self.config.services);
        let mut avoid = catalog.sensitive_ports().tcp;
        avoid.extend(state.openings.shares.list.iter().map(|share| PortRange {
            from: share.port,
            to: share.port,
        }));
        Response::ShareWay {
            addresses: reached.own,
            avoid,
        }
    }

    /// Ouvre le port d'un partage. C'est son serveur qui le demande : le partage s'arrête
    /// avec lui.
    pub fn share(&self, client: &Connection, asked: &Asked) -> Response {
        let Ok(caller) = socket_peercred(client.stream()) else {
            return Response::Refused(Refusal::NotAuthorized);
        };
        let path = Path::new(&asked.path);
        let is_valid = path.is_absolute()
            && path.file_name().is_some()
            && asked.path.len() <= MAX_PATH
            && !asked.path.chars().any(char::is_control);
        if !is_valid {
            return Response::Refused(Refusal::InvalidName(asked.path.clone()));
        }
        // Avant de bloquer les autres demandes : lire tout le pare-feu peut être long.
        let account = caller.uid.as_raw();
        let served = self.check_served(&asked.with, asked.port, &asked.addresses, account);
        if let Err(refusal) = served {
            return Response::Refused(refusal);
        }
        let mut number = 0;
        let response = self.update(|state| {
            if state.locked && !asked.with.is_own() {
                return Err(Refusal::Lockdown);
            }
            if !exists(&self.groups(&state.store), &asked.with) {
                return Err(unknown(&asked.with));
            }
            let range = PortRange {
                from: asked.port,
                to: asked.port,
            };
            let catalog = state.store.catalog(&self.config.services);
            let ports = single(Protocol::Tcp, &range);
            let opening = state.openings.next_id();
            let shares = &mut state.openings.shares;
            shares.list.retain(|share| share.server.is_alive());
            if !is_empty(&common(&ports, &catalog.sensitive_ports()))
                || shares.list.iter().any(|share| share.port == asked.port)
            {
                return Err(Refusal::PortTaken(asked.port));
            }
            if shares.list.len() >= MAX_SHARES {
                return Err(Refusal::TooManyShares);
            }
            let given = Duration::from_secs(asked.seconds.clamp(1, MAX_SECONDS));
            shares.last_number += 1;
            number = shares.last_number;
            shares.list.push(Kept {
                number,
                opening,
                with: asked.with.clone(),
                path: asked.path.clone(),
                is_folder: asked.is_folder,
                port: asked.port,
                until: now() + given,
                given,
                addresses: asked.addresses.clone(),
                server: Server::new(caller.pid.as_raw_nonzero().get()),
                ended: false,
            });
            Ok(Vec::new())
        });
        if let Response::Refused(_) = response {
            return response;
        }
        let mut shares = self.shares().into_iter();
        match shares.find(|share| share.number == number) {
            Some(share) => Response::Shared(share),
            None => Response::Refused(Refusal::UnknownShare(number)),
        }
    }

    /// Ouvre le partage à des adresses arrivées depuis, une fois que son serveur y écoute.
    pub fn share_serve(&self, client: &Connection, number: u64, addresses: &[IpAddr]) -> Response {
        let Ok(caller) = socket_peercred(client.stream()) else {
            return Response::Refused(Refusal::NotAuthorized);
        };
        let pid = caller.pid.as_raw_nonzero().get();
        let known = {
            let state = self.state();
            let mut shares = state.openings.shares.clone();
            let is_server = shares.is_served_by(number, pid);
            let share = shares.get(number).ok();
            share
                .filter(|_| is_server)
                .map(|share| (share.with.clone(), share.port))
        };
        let Some((with, port)) = known else {
            return Response::Refused(Refusal::UnknownShare(number));
        };
        if let Err(refusal) = self.check_served(&with, port, addresses, caller.uid.as_raw()) {
            return Response::Refused(refusal);
        }
        self.update(|state| {
            let share = state.openings.shares.get(number)?;
            for address in addresses {
                if !share.addresses.contains(address) {
                    share.addresses.push(*address);
                }
            }
            Ok(Vec::new())
        })
    }

    /// Vérifie que ces adresses mènent aux destinataires, et que ce compte y écoute, lui seul.
    /// Sans cela, un programme pourrait ouvrir le port d'un service qui n'est pas à lui.
    fn check_served(
        &self,
        with: &Recipient,
        port: u16,
        addresses: &[IpAddr],
        account: u32,
    ) -> Result<(), Refusal> {
        let question = Question {
            member: String::new(),
            protocol: Protocol::Tcp,
            port,
        };
        let listening =
            Listening::read(&question).map_err(|error| Refusal::CheckFailed(error.to_string()))?;
        let (config, groups) = {
            let store = self.state().store.clone();
            self.usable(&store)
        };
        let own = reached(&config, &groups, with).own;
        if addresses.is_empty() || !addresses.iter().all(|address| own.contains(address)) {
            return Err(Refusal::NobodyToShareWith);
        }
        let links = config.links.iter();
        let links = links.map(|(name, link)| (name.as_str(), &link.addresses));
        let known = on_tailscale(&config);
        let tailscale = config.tailscale.iter();
        let tailscale = tailscale
            .flat_map(|name| [&config.tailscale_addresses, &known.pc].map(|own| (&**name, own)));
        let is_redirected = links.chain(tailscale).any(|(link, own)| {
            let mut own = own.iter().filter(|own| addresses.contains(own));
            own.any(|own| listening.redirects(link, own))
        });
        if is_redirected || !listening.is_only_from(account, addresses) {
            return Err(Refusal::PortTaken(port));
        }
        Ok(())
    }

    pub fn share_extend(&self, number: u64, seconds: u64, expected: Option<u64>) -> Response {
        self.update(|state| {
            let opening = state.openings.next_id();
            let is_locked = state.locked;
            let shares = &mut state.openings.shares;
            if is_locked && !shares.get(number)?.with.is_own() {
                return Err(Refusal::Lockdown);
            }
            shares.extend(number, expected, opening, seconds, now())?;
            Ok(Vec::new())
        })
    }

    pub fn share_stop(&self, number: u64) -> Response {
        self.update(|state| {
            state.openings.shares.stop(number)?;
            Ok(Vec::new())
        })
    }
}

fn unknown(with: &Recipient) -> Refusal {
    match with {
        Recipient::Member(name) => Refusal::UnknownMember(name.clone()),
        Recipient::Group(name) => Refusal::UnknownGroup(name.clone()),
        Recipient::OwnDevices | Recipient::OwnDevice(_) => Refusal::NobodyToShareWith,
    }
}
