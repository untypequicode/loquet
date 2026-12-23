//! Le réseau de ce PC en dehors des liens, et les adresses de membres qui y sont déjà.
//!
//! Sur une adresse du réseau local, le lien l'emporte : sa route ne vise qu'elle. Mais
//! il ne doit jamais prendre celles dont ce PC a besoin, qui sont alors désactivées.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::{IpAddr, Ipv4Addr},
    os::fd::AsFd,
    path::Path,
    time::{Duration, Instant},
};

use loquet::protocol::{Conflict, ConflictKind, Group};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::{Errno, retry_on_intr},
    net::{RecvFlags, recv},
};
use serde::{Deserialize, Serialize};

use crate::{
    Link,
    filter::{RUNTIME_DIR, replace_file},
    links::run,
};

/// Le réseau pour lequel les liens sont réglés.
const APPLIED_FILE: &str = "network.json";

/// Avec systemd-resolved, le premier fichier ne cite que ce PC.
const DNS_FILES: [&str; 2] = ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"];

/// La table des routes de Tailscale. Elles ne mènent à aucun réseau local de ce PC, et
/// changent avec chaque appareil.
const TAILSCALE_TABLE: &str = "52";

/// Un changement de réseau arrive en plusieurs messages : on attend le calme, mais
/// pas indéfiniment.
const QUIET: Timespec = Timespec {
    tv_sec: 1,
    tv_nsec: 0,
};
const MAX_WAIT: Duration = Duration::from_secs(5);

#[derive(Default, Serialize)]
pub struct Network {
    /// Les adresses de ce PC, et celles de diffusion.
    own: BTreeSet<Prefix>,
    gateways: BTreeSet<IpAddr>,
    /// Les serveurs WireGuard : passer par le lien pour les joindre le couperait.
    servers: BTreeSet<IpAddr>,
    dns: BTreeSet<IpAddr>,
    /// Les plages joignables sans passerelle, avec leur interface.
    local: BTreeSet<(Prefix, String)>,
    /// Sans état du réseau, toutes les adresses sont désactivées.
    unreadable: bool,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Prefix {
    address: IpAddr,
    length: u8,
}

/// Une route, telle que l'affiche `ip -json`.
#[derive(Deserialize)]
struct Route {
    dst: String,
    table: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    dev: Option<String>,
    #[serde(flatten)]
    hop: Hop,
    #[serde(default)]
    nexthops: Vec<Hop>,
}

#[derive(Deserialize)]
struct Hop {
    gateway: Option<IpAddr>,
    /// Une passerelle IPv6 pour une route IPv4.
    via: Option<Via>,
}

#[derive(Deserialize)]
struct Via {
    host: IpAddr,
}

impl Network {
    pub fn read(links: &BTreeMap<String, Link>) -> Self {
        Self::try_read(links).unwrap_or_else(|error| {
            eprintln!("cannot read the network, all member addresses are disabled: {error}");
            Self {
                unreadable: true,
                ..Self::default()
            }
        })
    }

    fn try_read(links: &BTreeMap<String, Link>) -> io::Result<Self> {
        let mut network = Self::default();
        // Un lien arrêté n'est pas dans les réponses de `ip` ni de `wg`.
        for link in links.values() {
            network.own.extend(link.addresses.iter().map(Prefix::host));
            network.servers.extend(endpoint_address(&link.endpoint));
        }

        let routes = run("ip", &["-json", "route", "show", "table", "all"])?;
        for route in serde_json::from_slice::<Vec<Route>>(&routes.stdout)? {
            network.add(route, links);
        }

        let endpoints = run("wg", &["show", "all", "endpoints"])?;
        let endpoints = String::from_utf8_lossy(&endpoints.stdout);
        let endpoints = endpoints.lines().filter_map(|line| line.split('\t').nth(2));
        network
            .servers
            .extend(endpoints.filter_map(endpoint_address));

        for file in DNS_FILES {
            match fs::read(file) {
                Ok(content) => network.dns.extend(name_servers(&content)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(network)
    }

    fn add(&mut self, route: Route, links: &BTreeMap<String, Link>) {
        if route.table.as_deref() == Some(TAILSCALE_TABLE) {
            return;
        }
        let mut has_gateway = false;
        for hop in [route.hop].into_iter().chain(route.nexthops) {
            let gateway = hop.gateway.or(hop.via.map(|via| via.host));
            has_gateway |= gateway.is_some();
            self.gateways.extend(gateway);
        }
        // Les adresses de lien local changent avec chaque conteneur, et sont toutes
        // refusées par `conflict`.
        let Some(prefix) = Prefix::parse(&route.dst).filter(|p| !is_link_local(&p.address)) else {
            return;
        };
        if route.table.as_deref() == Some("local") {
            self.own.insert(prefix);
        } else if let Some(interface) = route.dev
            && !has_gateway
            // Plus large, c'est un VPN qui prend tout le trafic (`0.0.0.0/1`).
            && prefix.length > 3
            && route.kind.is_none()
            && !links.contains_key(&interface)
        {
            self.local.insert((prefix, interface));
        }
    }

    pub fn conflict(&self, address: &IpAddr) -> Option<ConflictKind> {
        if self.unreadable {
            return Some(ConflictKind::UnreadableNetwork);
        }
        if is_special(address) || self.own.iter().any(|own| own.contains(address)) {
            return Some(ConflictKind::OwnAddress);
        }
        if self.gateways.contains(address) {
            return Some(ConflictKind::Gateway);
        }
        if self.servers.contains(address) {
            return Some(ConflictKind::WireguardServer);
        }
        let (_, interface) = self
            .local
            .iter()
            .find(|(range, _)| range.contains(address))?;
        // Ailleurs que sur le réseau local, le serveur DNS peut être un membre.
        Some(if self.dns.contains(address) {
            ConflictKind::DnsServer
        } else {
            ConflictKind::LocalNetwork(interface.clone())
        })
    }

    /// Pourquoi un lien ne doit pas prendre cette adresse. Rien s'il le peut.
    pub fn forbids(&self, address: &IpAddr) -> Option<ConflictKind> {
        self.conflict(address)
            .filter(|kind| !matches!(kind, ConflictKind::LocalNetwork(_)))
    }

    pub fn keep_usable(&self, groups: &mut [Group]) {
        let members = groups.iter_mut().flat_map(|group| &mut group.members);
        for device in members.flat_map(|member| &mut member.devices) {
            device
                .addresses
                .retain(|address| self.forbids(address).is_none());
        }
    }

    /// Tous les conflits, y compris ceux des groupes éteints.
    pub fn conflicts(&self, groups: &[Group]) -> Vec<Conflict> {
        let mut conflicts = Vec::new();
        for member in groups.iter().flat_map(|group| &group.members) {
            for device in &member.devices {
                for address in &device.addresses {
                    let Some(kind) = self.conflict(address) else {
                        continue;
                    };
                    let conflict = Conflict {
                        member: member.name.clone(),
                        device: device.name.clone(),
                        address: *address,
                        kind,
                    };
                    // Un membre peut être dans plusieurs groupes.
                    if !conflicts.contains(&conflict) {
                        conflicts.push(conflict);
                    }
                }
            }
        }
        conflicts
    }

    pub fn is_unreadable(&self) -> bool {
        self.unreadable
    }

    /// À appeler quand les liens sont réglés. Sinon, le prochain message du noyau
    /// fait réessayer.
    pub fn remember(&self) -> io::Result<()> {
        let file = Path::new(RUNTIME_DIR).join(APPLIED_FILE);
        replace_file(&file, &serde_json::to_vec(self)?)
    }

    pub fn is_applied(&self) -> bool {
        let applied = fs::read(Path::new(RUNTIME_DIR).join(APPLIED_FILE));
        applied.is_ok_and(|applied| serde_json::to_vec(self).is_ok_and(|now| now == applied))
    }
}

/// Lit les messages du noyau jusqu'au calme.
pub fn wait_until_quiet(messages: impl AsFd) -> io::Result<()> {
    let start = Instant::now();
    while start.elapsed() < MAX_WAIT {
        let mut sockets = [PollFd::new(&messages, PollFlags::IN)];
        if retry_on_intr(|| poll(&mut sockets, Some(&QUIET)))? == 0 {
            break;
        }
        // Le contenu ne compte pas, ni la perte d'une partie des messages.
        match recv(&messages, &mut [0; 8192][..], RecvFlags::DONTWAIT) {
            Ok(_) | Err(Errno::AGAIN | Errno::INTR | Errno::NOBUFS) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

impl Prefix {
    fn host(address: &IpAddr) -> Self {
        Self {
            address: *address,
            length: if address.is_ipv6() { 128 } else { 32 },
        }
    }

    /// Rien pour `default`.
    pub fn parse(text: &str) -> Option<Self> {
        match text.split_once('/') {
            Some((address, length)) => Some(Self {
                address: address.parse().ok()?,
                length: length.parse().ok()?,
            }),
            None => Some(Self::host(&text.parse().ok()?)),
        }
    }

    pub fn contains(&self, address: &IpAddr) -> bool {
        let (range, address, bits) = match (self.address, address) {
            (IpAddr::V4(range), IpAddr::V4(address)) => {
                (range.to_bits().into(), address.to_bits().into(), 32)
            }
            (IpAddr::V6(range), IpAddr::V6(address)) => (range.to_bits(), address.to_bits(), 128),
            _ => return false,
        };
        let ignored = bits - u32::from(self.length);
        // Décaler de 128 bits est impossible : une plage entière contient tout.
        (range ^ address).checked_shr(ignored).unwrap_or(0) == 0
    }
}

/// Une adresse qui ne désigne jamais un appareil au bout d'un lien.
fn is_special(address: &IpAddr) -> bool {
    address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || is_link_local(address)
        || *address == Ipv4Addr::BROADCAST
}

fn is_link_local(address: &IpAddr) -> bool {
    matches!(address, IpAddr::V6(address) if address.is_unicast_link_local())
}

/// `192.0.2.1:51820`, `[fe80::1%eth0]:51820`. Rien pour un nom ou `(none)`.
fn endpoint_address(endpoint: &str) -> Option<IpAddr> {
    let (host, _port) = endpoint.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.split('%').next()?.parse().ok()
}

fn name_servers(file: &[u8]) -> Vec<IpAddr> {
    String::from_utf8_lossy(file)
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let address = words.next().filter(|word| *word == "nameserver");
            address.and(words.next())?.split('%').next()?.parse().ok()
        })
        .collect()
}
