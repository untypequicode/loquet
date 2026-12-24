//! Le réseau de ce PC en dehors des liens, et les adresses de membres qui y sont déjà.
//!
//! Sur une adresse du réseau local, le lien l'emporte : sa route ne vise qu'elle. Mais
//! il ne doit jamais prendre celles dont ce PC a besoin, qui sont alors désactivées.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
    Config, Link,
    filter::{RUNTIME_DIR, replace_file},
    links::{is_running, run},
    own_devices::DeclaredDevice,
    store::Store,
    tunnel::{TABLE, Tunnel},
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
    /// Les serveurs WireGuard, après le nom de leur interface. Un lien qui passerait par
    /// lui-même pour joindre le sien ne marcherait pas.
    servers: BTreeSet<(String, IpAddr)>,
    /// Les adresses que chaque lien peut prendre, même quand rien n'est ouvert.
    behind: BTreeMap<String, BTreeSet<IpAddr>>,
    /// Les relais rejoints par une invitation, avec leur adresse dans la session.
    relays: BTreeMap<String, IpAddr>,
    /// Les adresses venues d'un autre PC à travers un relais.
    received: BTreeSet<IpAddr>,
    /// Les appareils de Mes PC que déclare NixOS.
    own_devices: BTreeSet<IpAddr>,
    /// Les liens que le propriétaire démarre lui-même, et qui sont arrêtés.
    left_stopped: BTreeSet<String>,
    dns: BTreeSet<IpAddr>,
    /// Les liens de Loquet.
    links: BTreeSet<String>,
    /// Les plages joignables sans passerelle, avec leur interface.
    local: BTreeSet<(Prefix, String)>,
    /// Les réseaux des adresses de ce PC, avec leur interface. Une route qu'annonce la box
    /// n'y est pas.
    connected: BTreeSet<(Prefix, String)>,
    /// Les interfaces qui mènent à une passerelle.
    uplinks: BTreeSet<String>,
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

/// Une interface, telle que l'affiche `ip -json address`.
#[derive(Deserialize)]
struct Interface {
    ifname: Option<String>,
    #[serde(default)]
    addr_info: Vec<OwnAddress>,
}

#[derive(Deserialize)]
struct OwnAddress {
    local: Option<IpAddr>,
    prefixlen: Option<u8>,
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
    pub fn read(config: &Config, store: &Store) -> Self {
        Self::try_read(config, store).unwrap_or_else(|error| {
            eprintln!("cannot read the network, all member addresses are disabled: {error}");
            Self {
                unreadable: true,
                ..Self::default()
            }
        })
    }

    fn try_read(config: &Config, store: &Store) -> io::Result<Self> {
        let mut network = Self::default();
        for group in config.groups(store) {
            let Some(link) = group.link else { continue };
            let devices = group.members.into_iter().flat_map(|member| member.devices);
            let behind = network.behind.entry(link).or_default();
            behind.extend(devices.flat_map(|device| device.addresses));
        }
        for device in &config.own_devices {
            let behind = network.behind.entry(device.link.clone()).or_default();
            behind.extend(&device.addresses);
            network.own_devices.extend(&device.addresses);
        }

        let links = &config.clone().with_imported(store).links;
        // Un lien arrêté n'est pas dans les réponses de `ip` ni de `wg`.
        for (name, link) in links {
            network.own.extend(link.addresses.iter().map(Prefix::host));
            if let Some(control) = link.control {
                network.relays.insert(name.clone(), control);
                let peers = link.peers.iter().flatten();
                network
                    .received
                    .extend(peers.flat_map(|peer| &peer.addresses));
            }
            let server = link.endpoint.as_deref().and_then(endpoint_address);
            let server = server.map(|server| (name.clone(), server.ip()));
            network.servers.extend(server);
            network.links.insert(name.clone());
            if !link.auto_start && !is_running(name) {
                network.left_stopped.insert(name.clone());
            }
        }

        let routes = run("ip", &["-json", "route", "show", "table", "all"])?;
        for route in serde_json::from_slice::<Vec<Route>>(&routes.stdout)? {
            network.add(route, links);
        }

        let shown = run("ip", &["-json", "address", "show"])?;
        for interface in serde_json::from_slice::<Vec<Interface>>(&shown.stdout)? {
            let Some(name) = interface.ifname.filter(|name| !links.contains_key(name)) else {
                continue;
            };
            for own in interface.addr_info {
                if let (Some(address), Some(length)) = (own.local, own.prefixlen) {
                    let range = Prefix { address, length }.network();
                    network.connected.insert((range, name.clone()));
                }
            }
        }

        let endpoints = run("wg", &["show", "all", "endpoints"])?;
        let endpoints = String::from_utf8_lossy(&endpoints.stdout);
        network.servers.extend(endpoints.lines().filter_map(|line| {
            let mut fields = line.split('\t');
            let interface = fields.next()?;
            let server = endpoint_address(fields.nth(1)?)?;
            Some((interface.to_owned(), server.ip()))
        }));

        for file in DNS_FILES {
            match fs::read(file) {
                Ok(content) => network.dns.extend(name_servers(&content)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        // Celui du tunnel complet passe par lui, même s'il a une adresse du réseau local.
        if let Some(link) = Tunnel::load()?.and_then(|tunnel| links.get(&tunnel.link)) {
            network
                .dns
                .retain(|dns| !link.full_tunnel.dns.contains(dns));
        }
        Ok(network)
    }

    fn add(&mut self, route: Route, links: &BTreeMap<String, Link>) {
        if matches!(route.table.as_deref(), Some(TAILSCALE_TABLE | TABLE)) {
            return;
        }
        let mut has_gateway = false;
        for hop in [route.hop].into_iter().chain(route.nexthops) {
            let gateway = hop.gateway.or(hop.via.map(|via| via.host));
            has_gateway |= gateway.is_some();
            self.gateways.extend(gateway);
        }
        if has_gateway && let Some(interface) = &route.dev {
            self.uplinks.insert(interface.clone());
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

    /// Le conflit d'une adresse de membre, sur le lien de son groupe s'il en a un.
    fn conflict(&self, link: Option<&str>, address: &IpAddr) -> Option<ConflictKind> {
        // Un appareil de Mes PC a tous les accès : il ne peut pas être aussi à un membre,
        // qui prendrait sa route.
        if self.own_devices.contains(address) {
            return Some(ConflictKind::OwnDevice);
        }
        // Celle d'un relais n'est à personne d'autre.
        if self.relays.values().any(|control| control == address) {
            return Some(ConflictKind::OwnAddress);
        }
        if self.received.contains(address) {
            return self.conflict_if_received(link, address);
        }
        self.conflict_on_network(link, address)
    }

    /// Le conflit d'une adresse que le propriétaire n'a pas choisie. Celui qui l'envoie
    /// pourrait prendre la place d'une machine du réseau local, ou du serveur DNS.
    fn conflict_if_received(&self, link: Option<&str>, address: &IpAddr) -> Option<ConflictKind> {
        match self.conflict_on_network(link, address) {
            Some(ConflictKind::LocalNetwork(interface)) => {
                Some(ConflictKind::ReceivedOnLocalNetwork(interface))
            }
            None if self.dns.contains(address) => Some(ConflictKind::DnsServer),
            conflict => conflict,
        }
    }

    fn conflict_on_network(&self, link: Option<&str>, address: &IpAddr) -> Option<ConflictKind> {
        if self.unreadable {
            return Some(ConflictKind::UnreadableNetwork);
        }
        if is_special(address) || self.own.iter().any(|own| own.contains(address)) {
            return Some(ConflictKind::OwnAddress);
        }
        if self.gateways.contains(address) {
            return Some(ConflictKind::Gateway);
        }
        if link.is_some_and(|link| self.is_server_for(link, address)) {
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

    /// Vrai si le lien a besoin de ce serveur : c'est le sien, ou celui d'un lien dans lequel
    /// il passe. Dans une boucle, chaque lien a besoin de tous les serveurs.
    fn is_server_for(&self, link: &str, address: &IpAddr) -> bool {
        let needed = self.needed_by(link);
        let mut servers = self.servers.iter();
        // D'un tunnel que Loquet ne gère pas, on ne sait pas où il passe.
        servers.any(|(name, server)| {
            server == address && (needed.contains(&name.as_str()) || !self.links.contains(name))
        })
    }

    /// Ce lien, et ceux dans lesquels passe son trafic chiffré, directement ou non.
    pub fn needed_by<'a>(&'a self, link: &'a str) -> Vec<&'a str> {
        let mut needed = vec![link];
        let mut index = 0;
        while let Some(link) = needed.get(index).copied() {
            index += 1;
            for (_, server) in self.servers.iter().filter(|(name, _)| name == link) {
                for (carrier, behind) in &self.behind {
                    if behind.contains(server) && !needed.contains(&carrier.as_str()) {
                        needed.push(carrier);
                    }
                }
            }
        }
        needed
    }

    /// Les adresses que seuls les groupes décident de laisser joindre, même quand tout
    /// Internet passe par `link`. Un lien laissé arrêté laisse les siennes au réseau.
    pub fn members_during(&self, link: &str) -> BTreeSet<IpAddr> {
        let behind = self.behind.iter();
        behind
            .filter(|(name, _)| *name == link || !self.left_stopped.contains(*name))
            .flat_map(|(_, addresses)| addresses)
            .copied()
            .collect()
    }

    /// Les réseaux des adresses de ce PC, avec leur interface.
    pub fn connected(&self) -> impl Iterator<Item = (&Prefix, &str)> {
        let connected = self.connected.iter();
        connected.map(|(range, name)| (range, name.as_str()))
    }

    pub fn is_uplink(&self, interface: &str) -> bool {
        self.uplinks.contains(interface)
    }

    /// Les plages joignables sans passerelle, avec leur interface.
    pub fn local(&self) -> impl Iterator<Item = (&Prefix, &str)> {
        self.local
            .iter()
            .map(|(range, name)| (range, name.as_str()))
    }

    /// Pourquoi un lien ne doit pas prendre l'adresse d'un membre. Rien s'il le peut.
    pub fn forbids(&self, link: Option<&str>, address: &IpAddr) -> Option<ConflictKind> {
        self.conflict(link, address).filter(is_blocking)
    }

    pub fn forbids_own_device(&self, link: &str, address: &IpAddr) -> Option<ConflictKind> {
        self.conflict_on_network(Some(link), address)
            .filter(is_blocking)
    }

    /// Pourquoi une adresse qui arrive par un relais est refusée, qu'elle soit pour ce PC, pour un
    /// autre ou pour le relais lui-même.
    pub fn forbids_received(&self, link: Option<&str>, address: &IpAddr) -> Option<ConflictKind> {
        self.conflict(link, address)
            .or_else(|| self.conflict_if_received(link, address))
            .map(|conflict| match conflict {
                ConflictKind::LocalNetwork(interface) => {
                    ConflictKind::ReceivedOnLocalNetwork(interface)
                }
                conflict => conflict,
            })
    }

    /// Pourquoi un relais déjà rejoint ne peut pas garder son adresse sur ce réseau.
    pub fn forbids_relay(&self, link: &str) -> Option<ConflictKind> {
        self.conflict_if_received(Some(link), self.relays.get(link)?)
    }

    pub fn keep_usable(&self, groups: &mut [Group]) {
        for group in groups {
            let members = group.members.iter_mut();
            for device in members.flat_map(|member| &mut member.devices) {
                device
                    .addresses
                    .retain(|address| self.forbids(group.link.as_deref(), address).is_none());
            }
        }
    }

    /// Tous les conflits, y compris ceux des groupes éteints.
    pub fn conflicts(&self, groups: &[Group], own_devices: &[DeclaredDevice]) -> Vec<Conflict> {
        let mut conflicts = Vec::new();
        let mut add = |link: Option<&str>, member: &str, device: &str, address, kind| {
            // Un lien laissé arrêté ne prend rien : l'adresse mène au réseau local, comme
            // le veut son propriétaire.
            let is_expected = matches!(kind, ConflictKind::LocalNetwork(_))
                && link.is_some_and(|link| self.left_stopped.contains(link));
            let conflict = Conflict {
                member: member.to_owned(),
                device: device.to_owned(),
                address,
                kind,
            };
            // Un membre peut être dans plusieurs groupes.
            if !is_expected && !conflicts.contains(&conflict) {
                conflicts.push(conflict);
            }
        };
        for own in own_devices {
            for address in &own.addresses {
                if let Some(kind) = self.conflict_on_network(Some(&own.link), address) {
                    add(Some(&own.link), &own.name, &own.name, *address, kind);
                }
            }
        }
        for (link, address) in &self.relays {
            if let Some(kind) = self.forbids_relay(link) {
                add(Some(link), link, "loquet-relay", *address, kind);
            }
        }
        for group in groups {
            let link = group.link.as_deref();
            for member in &group.members {
                for device in &member.devices {
                    for address in &device.addresses {
                        if let Some(kind) = self.conflict(link, address) {
                            add(link, &member.name, &device.name, *address, kind);
                        }
                    }
                }
            }
        }
        conflicts
    }

    /// Comment ce PC est branché, sans ce que changent les liens eux-mêmes.
    pub fn surroundings(&self) -> impl Serialize {
        (&self.own, &self.gateways, &self.local, self.unreadable)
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

impl fmt::Display for Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.length)
    }
}

impl Prefix {
    /// La plage entière à laquelle appartient cette adresse.
    fn network(self) -> Self {
        let address = match self.address {
            IpAddr::V4(address) => {
                let rest = u32::MAX.checked_shr(self.length.into()).unwrap_or(0);
                IpAddr::V4((address.to_bits() & !rest).into())
            }
            IpAddr::V6(address) => {
                let rest = u128::MAX.checked_shr(self.length.into()).unwrap_or(0);
                IpAddr::V6((address.to_bits() & !rest).into())
            }
        };
        Self { address, ..self }
    }

    pub fn length(&self) -> u8 {
        self.length
    }

    pub fn is_ipv6(&self) -> bool {
        self.address.is_ipv6()
    }

    /// Vrai si toute la plage est dans l'autre.
    pub fn is_in(&self, other: &Self) -> bool {
        other.length <= self.length && other.contains(&self.address)
    }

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

/// Sur une adresse du réseau local, le lien l'emporte.
fn is_blocking(kind: &ConflictKind) -> bool {
    !matches!(kind, ConflictKind::LocalNetwork(_))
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
pub fn endpoint_address(endpoint: &str) -> Option<SocketAddr> {
    let (host, port) = endpoint.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let address = host.split('%').next()?.parse().ok()?;
    Some(SocketAddr::new(address, port.parse().ok()?))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        for (own, network) in [
            ("192.168.1.20/24", "192.168.1.0/24"),
            ("10.233.1.1", "10.233.1.1/32"),
            ("10.1.2.3/0", "0.0.0.0/0"),
            ("fd91::20/64", "fd91::/64"),
            ("fd90::2", "fd90::2/128"),
        ] {
            let own = Prefix::parse(own).unwrap();
            assert_eq!(own.network().to_string(), network);
        }
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn network() -> Network {
        let link = "lq-relais".to_owned();
        Network {
            own: [Prefix::host(&address("10.91.0.5"))].into(),
            gateways: [address("10.91.77.1")].into(),
            dns: [address("10.91.88.9")].into(),
            links: [link.clone()].into(),
            relays: [(link, address("10.91.0.1"))].into(),
            received: [address("10.91.77.9"), address("10.91.5.5")].into(),
            local: [(Prefix::parse("10.91.77.0/24").unwrap(), "eth0".to_owned())].into(),
            ..Network::default()
        }
    }

    /// Une machine du réseau local, un serveur DNS derrière la passerelle, et le reste.
    #[test]
    fn a_received_address_takes_nothing_from_the_network() {
        let network = network();
        let refused = |text| network.forbids_received(Some("lq-relais"), &address(text));
        let local = ConflictKind::ReceivedOnLocalNetwork("eth0".to_owned());
        assert_eq!(refused("10.91.77.8"), Some(local));
        assert_eq!(refused("10.91.88.9"), Some(ConflictKind::DnsServer));
        assert_eq!(refused("10.91.77.1"), Some(ConflictKind::Gateway));
        assert_eq!(refused("10.91.0.1"), Some(ConflictKind::OwnAddress));
        assert_eq!(refused("10.91.0.5"), Some(ConflictKind::OwnAddress));
        assert_eq!(refused("10.91.5.6"), None);
    }

    /// Le réseau a pu changer depuis. Une adresse choisie à la main garde son lien.
    #[test]
    fn a_received_address_is_disabled_when_the_network_changes() {
        let network = network();
        let forbidden = |text| network.forbids(Some("lq-relais"), &address(text));
        assert!(forbidden("10.91.77.9").is_some());
        assert_eq!(forbidden("10.91.5.5"), None);
        assert_eq!(forbidden("10.91.77.8"), None);
    }

    #[test]
    fn a_relay_gives_way_to_the_local_network() {
        let mut network = network();
        assert_eq!(network.forbids_relay("lq-relais"), None);
        let around = Prefix::parse("10.91.0.0/16").unwrap();
        network.local.insert((around, "eth1".to_owned()));
        assert!(network.forbids_relay("lq-relais").is_some());
    }
}
