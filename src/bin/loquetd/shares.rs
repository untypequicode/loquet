//! Les partages : un fichier ou un dossier servi par `loquet`, et l'ouverture qui mène à
//! son port.
//!
//! Le serveur tourne sous le compte du propriétaire. `loquetd` vérifie que c'est bien lui qui
//! écoute, ouvre son port aux seuls destinataires, et ferme ce port à tous les autres, même
//! si une autorisation le leur donnerait. Il reste fermé tant que le serveur n'a pas fini.

use std::{collections::BTreeSet, fs, net::IpAddr, path::Path, time::Duration};

use loquet::{
    check::Question,
    protocol::{
        Access, Connection, Direction, Group, MAX_SECONDS, Member, PortRange, Ports, Protocol,
        Reach, Recipient, Refusal, Response, Scope, Share, Target,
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
    own_devices::{self, OwnDevices},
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
    /// Celles de ce PC où il a commencé à écouter.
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

/// Par où un partage est joint : les adresses de ce PC, et celles des destinataires.
#[derive(Default)]
struct Reached {
    own: Vec<IpAddr>,
    devices: Vec<IpAddr>,
}

impl Reached {
    /// Une adresse de ce PC ne sert que si quelqu'un peut la joindre.
    fn add(&mut self, own: &[IpAddr], devices: &[IpAddr]) {
        for address in own {
            let mut devices = devices.iter();
            if devices.any(|device| device.is_ipv6() == address.is_ipv6())
                && !self.own.contains(address)
            {
                self.own.push(*address);
            }
        }
        for device in devices {
            if !self.devices.contains(device) {
                self.devices.push(*device);
            }
        }
    }
}

/// `config` et `groups` : sans les adresses désactivées.
fn reached(config: &Config, groups: &[Group], with: &Recipient) -> Reached {
    let mut reached = Reached::default();
    let mut ways = member_grants(groups, with, 0, None);
    if *with == Recipient::OwnDevices {
        ways.extend(own_devices::grants(config));
    }
    for grant in ways {
        if let Some((_, own)) = config.interface(&grant.via) {
            reached.add(own, &grant.devices);
        }
    }
    if *with == Recipient::OwnDevices && config.tailscale.is_some() {
        let known = OwnDevices::load().unwrap_or_else(|error| {
            eprintln!("own devices: {error}");
            OwnDevices::default()
        });
        let devices = known.devices.iter().flat_map(|device| &device.addresses);
        reached.add(&known.pc, &devices.copied().collect::<Vec<_>>());
    }
    reached
}

/// Ce port, et rien d'autre, pour les membres concernés. Rien pour Mes PC, qui joignent déjà
/// tout.
fn member_grants(
    groups: &[Group],
    with: &Recipient,
    port: u16,
    until: Option<Duration>,
) -> Vec<Grant> {
    let range = PortRange {
        from: port,
        to: port,
    };
    let scope = Scope {
        member: None,
        permission: Some(Reach {
            direction: Direction::Incoming,
            target: Target::Ports(Protocol::Tcp, range.clone()),
        }),
    };
    let concerned = groups.iter().filter_map(|group| {
        let mut only = group.clone();
        match with {
            Recipient::OwnDevices => return None,
            Recipient::Member(name) => only.members.retain(|member| member.name == *name),
            Recipient::Group(name) if *name == group.name => {}
            Recipient::Group(_) => return None,
        }
        // Les autres autorisations ne comptent pas ici.
        only.incoming = Access::Only(single(Protocol::Tcp, &range));
        only.outgoing = Access::Only(Ports::default());
        for member in &mut only.members {
            (member.incoming, member.outgoing) = Default::default();
        }
        Some(only)
    });
    concerned
        .flat_map(|group| grants(&group, &scope, until))
        .collect()
}

fn exists(groups: &[Group], with: &Recipient) -> bool {
    let has = |group: &Group, name: &str| {
        let mut members = group.members.iter();
        members.any(|member: &Member| member.name == name)
    };
    match with {
        Recipient::OwnDevices => true,
        Recipient::Member(name) => groups.iter().any(|group| has(group, name)),
        Recipient::Group(name) => groups.iter().any(|group| group.name == *name),
    }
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
        let grants = self.grants(groups);
        for (suffix, rules) in filter::CHAINS {
            match suffix {
                "in" => incoming = rules(config, &grants),
                "out" => outgoing = rules(config, &grants),
                // Un partage n'est jamais dans un conteneur.
                _ => {}
            }
        }
        for share in &self.list {
            let mut own: BTreeSet<IpAddr> = share.addresses.iter().copied().collect();
            own.extend(reached(config, groups, &share.with).own);
            let own: Vec<IpAddr> = own.into_iter().collect();
            let port = share.port;
            for family in ["ip", "ip6"] {
                let Some(own) = filter::addresses(&own, family) else {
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
                let mut reached = reached(config, groups, &share.with);
                // Le lien n'a plus d'adresse en ce moment.
                if reached.own.is_empty() {
                    reached.own.clone_from(&share.addresses);
                }
                let name = Path::new(&share.path).file_name()?.to_str()?;
                let file = (!share.is_folder).then_some(name);
                let urls = reached.own.iter();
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
                    active: !is_cut || share.with == Recipient::OwnDevices,
                    urls: urls.collect(),
                    by_name: host_name().map(|host| url::of(&host, share.port, file)),
                    addresses: reached.own,
                    recipients: reached.devices,
                })
            })
            .collect()
    }

    fn get(&mut self, number: u64) -> Result<&mut Kept, Refusal> {
        let mut shares = self.list.iter_mut().filter(|share| !share.ended);
        let share = shares.find(|share| share.number == number);
        share.ok_or(Refusal::UnknownShare(number))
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
        if is_cut && *with != Recipient::OwnDevices {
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
        let addresses = match self.served(asked, caller.uid.as_raw()) {
            Ok(addresses) => addresses,
            Err(refusal) => return Response::Refused(refusal),
        };
        let mut number = 0;
        let response = self.update(|state| {
            if state.locked && asked.with != Recipient::OwnDevices {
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
                addresses: addresses.clone(),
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

    /// Les adresses de ce partage, si c'est bien ce compte qui y écoute, et lui seul. Sans
    /// cela, un programme pourrait ouvrir le port d'un service qui n'est pas à lui.
    fn served(&self, asked: &Asked, account: u32) -> Result<Vec<IpAddr>, Refusal> {
        let question = Question {
            member: String::new(),
            protocol: Protocol::Tcp,
            port: asked.port,
        };
        let listening =
            Listening::read(&question).map_err(|error| Refusal::CheckFailed(error.to_string()))?;
        let (config, groups) = {
            let store = self.state().store.clone();
            self.usable(&store)
        };
        let addresses = reached(&config, &groups, &asked.with).own;
        if addresses.is_empty() {
            return Err(Refusal::NobodyToShareWith);
        }
        let grants = member_grants(&groups, &asked.with, asked.port, None);
        let vias = grants.into_iter().map(|grant| grant.via);
        let is_redirected = vias
            .chain([Via::Tailscale])
            .chain(
                config
                    .own_devices
                    .iter()
                    .map(|own| Via::Wireguard(own.link.clone())),
            )
            .filter_map(|via| config.interface(&via))
            .any(|(link, own)| own.iter().any(|own| listening.redirects(link, own)));
        if is_redirected || !listening.is_only_from(account, &addresses) {
            return Err(Refusal::PortTaken(asked.port));
        }
        Ok(addresses)
    }

    pub fn share_extend(&self, number: u64, seconds: u64, expected: Option<u64>) -> Response {
        self.update(|state| {
            let opening = state.openings.next_id();
            let is_locked = state.locked;
            let shares = &mut state.openings.shares;
            if is_locked && shares.get(number)?.with != Recipient::OwnDevices {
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
        Recipient::OwnDevices => Refusal::NobodyToShareWith,
    }
}
