//! Le tunnel complet : tout Internet par un lien, tant que le propriétaire le veut.
//!
//! Tout est dans le noyau : une fois en place, il tient sans loquetd. Deux barrières
//! empêchent Internet de passer à côté :
//! - une table de routes à part, qui refuse ce que le lien ne prend pas ;
//! - une table du pare-feu à part, qui refuse ce qui sort ailleurs.
//!
//! Elles restent même sans le lien, et quand le pare-feu du système est arrêté.
//!
//! Le trafic chiffré du lien porte une marque, qui le fait passer à côté des deux.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

use loquet::{
    protocol::{FullTunnel, OnFailure, TunnelState},
    wireguard::LINK_PREFIX,
};
use serde::{Deserialize, Serialize};

use crate::{
    Config, Link,
    filter::{self, ACCEPT, RUNTIME_DIR, addresses, replace_file, set},
    imports::is_imported,
    links::{self, run},
    network::{Network, Prefix, endpoint_address},
};

/// La table des routes, et la marque du trafic chiffré. Un numéro au hasard, qu'un autre
/// programme n'utilise sans doute pas : « lq » en ASCII.
pub const TABLE: &str = "27761";
pub const MARK: &str = "0x6c71";

/// Le service qui suit le tunnel et règle le DNS (`nix/full-tunnel.nix`).
const WATCH_UNIT: &str = "loquet-full-tunnel.service";

/// Retient dans le noyau les échanges chiffrés marqués, pour marquer aussi leurs réponses :
/// sinon elles sembleraient arriver par la mauvaise interface. Voir `nix/filter.nix`.
const ENCRYPTED: &str = "91";

/// Remplies ici. Vides sans tunnel. Dans `nix/filter.nix`.
const CHAINS: [&str; 4] = ["tunnel_mark", "tunnel_in", "tunnel_out", "tunnel_forward"];

/// Les réseaux locaux possibles. Un réseau public ne peut pas en être un : sinon, une box
/// malveillante ferait passer à côté du tunnel les adresses de son choix.
const PRIVATE: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
];
const PRIVATE4: &str = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }";
const PRIVATE6: &str = "{ fc00::/7, fe80::/10 }";

/// Le plus grand réseau local. Une box choisit aussi la taille du sien : sans limite, elle
/// prendrait toutes les adresses privées, dont celles que le tunnel sert à joindre.
const LARGEST4: u8 = 16;
const LARGEST6: u8 = 64;

/// Les adresses de Tailscale. Quand il est là, elles ne sont qu'à lui.
const TAILSCALE4: &str = "100.64.0.0/10";
const TAILSCALE6: &str = "fd7a:115c:a1e0::/48";

/// La table du blocage. À part de celle de `nix/filter.nix` : elle reste quand le pare-feu
/// s'arrête.
const BARRIER: &str = "loquet_barrier";

const REJECT: &str = "reject with icmpx admin-prohibited\n";

/// Les priorités de nos règles de routage, avant celles de Tailscale (5210) : son trafic
/// chiffré suit ainsi le tunnel.
const ENCRYPTED_RULE: u32 = 5200;
const NEEDED_RULE: u32 = 5201;
const TAILSCALE_RULE: u32 = 5202;
const DNS_RULE: u32 = 5203;
const LAN_RULE: u32 = 5204;
const INTERNET_RULE: u32 = 5205;

/// Ce que Loquet retient du tunnel demandé, jusqu'au redémarrage.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Tunnel {
    pub link: String,
    /// Le lien était arrêté avant : il le redevient après.
    pub stop_after: bool,
    /// L'adresse des serveurs donnés par leur nom. Le DNS passe par le tunnel, et ne
    /// peut plus servir à retrouver le chemin du tunnel.
    pub servers: BTreeMap<String, IpAddr>,
}

/// Les choix de NixOS pour un lien, ou ce que dit une config importée.
#[derive(Clone, Deserialize)]
pub struct Options {
    pub allow: bool,
    pub dns: Vec<IpAddr>,
    pub allow_lan: bool,
    pub on_failure: OnFailure,
    /// La config importée ne fait pas passer l'IPv6.
    #[serde(default)]
    pub without_ipv6: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            allow: false,
            dns: Vec::new(),
            allow_lan: true,
            on_failure: OnFailure::default(),
            without_ipv6: false,
        }
    }
}

fn file(name: &str) -> PathBuf {
    Path::new(RUNTIME_DIR).join(name)
}

fn state_file() -> PathBuf {
    file("tunnel.json")
}

fn rules_file() -> PathBuf {
    file("tunnel.nft")
}

/// Le blocage, prêt pour `nft -f`. Le même chemin que dans `nix/full-tunnel.nix`.
fn barrier_file() -> PathBuf {
    file("barrier.nft")
}

/// Ce que dit [`crate::watch`] du serveur. Absent tant qu'il ne sait pas.
pub fn health_file() -> PathBuf {
    file("tunnel-health")
}

impl Tunnel {
    pub fn load() -> io::Result<Option<Self>> {
        match fs::read(state_file()) {
            Ok(content) => Ok(serde_json::from_slice(&content)?),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// `link` : absent si la config NixOS a retiré le lien, qui ne reviendra pas.
    pub fn state(&self, link: Option<&Link>) -> TunnelState {
        if link.is_some() && links::is_running(&self.link) {
            match fs::read_to_string(health_file()).as_deref() {
                Ok("up") => return TunnelState::Active,
                Ok("down") => {}
                _ => return TunnelState::Connecting,
            }
        }
        match link.map(|link| link.full_tunnel.on_failure) {
            Some(OnFailure::Direct) => TunnelState::Direct,
            _ => TunnelState::Blocked,
        }
    }
}

fn has_ipv6(link: &Link) -> bool {
    !link.full_tunnel.without_ipv6 && link.addresses.iter().any(IpAddr::is_ipv6)
}

fn has_ipv4(link: &Link) -> bool {
    link.addresses.iter().any(IpAddr::is_ipv4)
}

/// Ce que `wg` doit accepter en plus des membres.
pub fn internet(link: &Link) -> Vec<&'static str> {
    let families = [(has_ipv4(link), "0.0.0.0/0"), (has_ipv6(link), "::/0")];
    let families = families.into_iter().filter(|(has_family, _)| *has_family);
    families.map(|(_, all)| all).collect()
}

/// Pour l'affichage.
pub fn describe(config: &Config, name: &str, link: &Link, state: TunnelState) -> FullTunnel {
    let options = &link.full_tunnel;
    // Sans programme pour tenir le DNS, Loquet ne peut pas le changer.
    let dns = config.dns_manager.map(|_| options.dns.clone());
    FullTunnel {
        link: name.to_owned(),
        state,
        dns: dns.unwrap_or_default(),
        ipv6: has_ipv6(link),
        allow_lan: options.allow_lan,
        on_failure: options.on_failure,
    }
}

/// `destination`, puis l'interface. Sans interface, tout y est refusé.
type Route = (String, Option<String>);

/// Les options d'une règle de `ip rule`, après sa priorité.
type Rule = Vec<&'static str>;

/// Tout ce que le noyau doit avoir pour ce tunnel.
struct Plan {
    /// Le contenu des chaînes.
    filter: String,
    /// Le blocage. Absent quand Internet peut passer en direct.
    barrier: Option<String>,
    /// Les liens dont le trafic chiffré passe à côté du tunnel.
    marked: BTreeSet<String>,
    /// Pour l'IPv4, puis l'IPv6.
    routes: [BTreeSet<Route>; 2],
    rules: [BTreeMap<u32, Rule>; 2],
    /// Ce que le lien, s'il tourne, doit accepter de son serveur.
    accepted: Option<(String, Vec<&'static str>)>,
}

/// Les serveurs que joint chaque lien en marche, d'après `wg`.
fn servers() -> io::Result<Vec<(String, SocketAddr)>> {
    let shown = run("wg", &["show", "all", "endpoints"])?;
    let shown = String::from_utf8_lossy(&shown.stdout);
    let servers = shown.lines().filter_map(|line| {
        let mut fields = line.split('\t');
        Some((fields.next()?.to_owned(), endpoint_address(fields.nth(1)?)?))
    });
    Ok(servers.collect())
}

/// Les liens dont le trafic chiffré ne doit pas entrer dans le tunnel : le sien, ceux qui
/// le portent, et ceux que l'autre bout joint sur ce PC, à une adresse qui ne doit pas
/// changer.
pub fn marked(config: &Config, network: &Network, link: &str) -> BTreeSet<String> {
    let listening = config.links.iter();
    let listening = listening.filter(|(_, link)| link.listen_port.is_some());
    let needed = network.needed_by(link).into_iter();
    needed
        .map(str::to_owned)
        .chain(listening.map(|(name, _)| name.clone()))
        .collect()
}

/// L'adresse des serveurs donnés par leur nom, et dont le tunnel a besoin.
pub fn named_servers(
    config: &Config,
    network: &Network,
    link: &str,
) -> io::Result<BTreeMap<String, IpAddr>> {
    let marked = marked(config, network, link);
    let servers = servers()?.into_iter();
    let named = servers.filter(|(name, _)| marked.contains(name));
    Ok(named
        .filter_map(|(name, server)| {
            let endpoint = config.links.get(&name)?.endpoint.as_deref()?;
            let (host, _) = endpoint.rsplit_once(':')?;
            let is_name = endpoint_address(endpoint).is_none();
            is_name.then(|| (host.to_owned(), server.ip()))
        })
        .collect())
}

/// Vrai si cette interface mène à une vraie carte réseau, directement ou non. Un pont de
/// Docker ne mène qu'à ce PC.
fn is_physical(interface: &str) -> bool {
    let directory = Path::new("/sys/class/net").join(interface);
    directory.join("device").exists()
        || fs::read_dir(directory)
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| {
                let name = entry.file_name();
                let lower = name.to_str().and_then(|name| name.strip_prefix("lower_"));
                lower.is_some_and(is_physical)
            })
}

/// Un réseau qui n'existe que dans ce PC, comme ceux de Docker.
fn is_inside(network: &Network, interface: &str) -> bool {
    const ETHERNET: &str = "1";
    let kind = fs::read_to_string(format!("/sys/class/net/{interface}/type"));
    kind.is_ok_and(|kind| kind.trim() == ETHERNET)
        && !is_physical(interface)
        && !network.is_uplink(interface)
}

fn is_private(range: &Prefix) -> bool {
    let mut private = PRIVATE.iter().filter_map(|range| Prefix::parse(range));
    private.any(|private| range.is_in(&private))
}

/// Vrai si le blocage peut laisser passer cette adresse vers le réseau local.
pub fn is_local(address: &IpAddr) -> bool {
    let mut private = PRIVATE.iter().filter_map(|range| Prefix::parse(range));
    private.any(|private| private.contains(address))
}

fn is_tailscale(range: &Prefix) -> bool {
    let ranges = [TAILSCALE4, TAILSCALE6].into_iter();
    let mut ranges = ranges.filter_map(Prefix::parse);
    ranges.any(|tailscale| range.is_in(&tailscale) || tailscale.is_in(range))
}

fn family(range: &Prefix) -> &'static str {
    if range.is_ipv6() { "ip6" } else { "ip" }
}

impl Plan {
    /// `expected` : l'adresse que le serveur d'un lien va prendre.
    fn new(
        config: &Config,
        network: &Network,
        tunnel: &Tunnel,
        expected: Option<(&str, SocketAddr)>,
    ) -> io::Result<Self> {
        if network.is_unreadable() {
            return Err(io::Error::other("the network cannot be read"));
        }
        let name = &tunnel.link;
        let link = config.links.get(name);
        let is_running = link.is_some() && links::is_running(name);
        let blocks = tunnel.state(link) != TunnelState::Direct;
        let options = link.map_or_else(Options::default, |link| link.full_tunnel.clone());
        // Sans le lien, le plus sûr : rien ne reste joignable.
        let allow_lan = options.allow_lan && link.is_some();
        let marked = marked(config, network, name);

        let is_ours = |(range, interface): &(&Prefix, &str)| {
            let tailscale = config.tailscale.as_deref();
            Some(*interface) != tailscale
                && is_private(range)
                && !(tailscale.is_some() && is_tailscale(range))
        };
        let inside = network.local().filter(is_ours);
        let inside: Vec<_> = inside
            .filter(|(_, interface)| is_inside(network, interface))
            .collect();
        // Le réseau de sa propre adresse, et lui seul : une box peut aussi annoncer des
        // routes vers d'autres.
        let lan = network.connected().filter(is_ours);
        let lan: Vec<_> = lan
            .filter(|(range, interface)| {
                let largest = if range.is_ipv6() { LARGEST6 } else { LARGEST4 };
                range.length() >= largest && !is_inside(network, interface)
            })
            .collect();

        let mut routes = [BTreeSet::new(), BTreeSet::new()];
        let mut rules = [BTreeMap::new(), BTreeMap::new()];
        for (index, has_family) in [link.is_some_and(has_ipv4), link.is_some_and(has_ipv6)]
            .into_iter()
            .enumerate()
        {
            let default = "default".to_owned();
            routes[index].insert((default.clone(), None));
            if has_family && is_running {
                routes[index].insert((default, Some(name.clone())));
            }
            routes[index].extend(members(config, name, index)?);
            let inside = inside
                .iter()
                .filter(|(range, _)| range.is_ipv6() == (index == 1));
            routes[index]
                .extend(inside.map(|(range, name)| (range.to_string(), Some((*name).to_owned()))));
            if blocks {
                rules[index] = routing(index == 1, allow_lan, config.tailscale.is_some());
            }
        }

        let mut chains: BTreeMap<&str, String> = BTreeMap::new();
        let ports = config.links.values().filter_map(|link| link.listen_port);
        let mut servers = servers()?;
        servers.extend(expected.map(|(link, server)| (link.to_owned(), server)));
        let mark = chains.entry("tunnel_mark").or_default();
        // Aussi les erreurs du réseau qui en parlent.
        *mark += &format!("ct label {ENCRYPTED} meta mark set {MARK}\n");
        let ports: Vec<u16> = ports.collect();
        if !ports.is_empty() {
            let ports = set(ports);
            _ = writeln!(
                mark,
                "udp dport {ports} fib daddr type local meta mark set {MARK}"
            );
        }
        for (_, server) in servers.iter().filter(|(name, _)| marked.contains(name)) {
            let (family, server, port) = parts(server);
            _ = writeln!(
                mark,
                "{family} saddr {server} udp sport {port} meta mark set {MARK}"
            );
        }

        if let Some(link) = link {
            let others = servers.iter();
            let others = others.filter(|(name, _)| !marked.contains(name));
            let others: Vec<SocketAddr> = others.map(|(_, server)| *server).collect();
            let members: Vec<IpAddr> = network.members_during(name).into_iter().collect();
            let exchanges = exchanges(name, link, &others, &members, config.tailscale.is_some());
            chains.extend(exchanges);
        }
        let barrier = blocks.then(|| {
            let outside: BTreeSet<&str> = network
                .local()
                .chain(network.connected())
                .map(|(_, interface)| interface)
                .filter(|interface| !is_inside(network, interface))
                .collect();
            barrier(config, &inside, &outside, allow_lan.then_some(&lan))
        });
        let chains = CHAINS.iter().map(|chain| {
            let rules = chains.get(chain).map_or("", String::as_str);
            filter::block(chain, rules)
        });

        Ok(Self {
            filter: chains.collect(),
            barrier,
            marked,
            routes,
            rules,
            accepted: link
                .filter(|_| is_running)
                .map(|link| (name.clone(), internet(link))),
        })
    }
}

fn parts(server: &SocketAddr) -> (&'static str, IpAddr, u16) {
    let family = if server.is_ipv6() { "ip6" } else { "ip" };
    (family, server.ip(), server.port())
}

/// Les règles de routage, à la manière de `wg-quick`.
fn routing(is_ipv6: bool, allow_lan: bool, has_tailscale: bool) -> BTreeMap<u32, Rule> {
    let mut rules = BTreeMap::from([
        (ENCRYPTED_RULE, vec!["fwmark", MARK, "lookup", "main"]),
        // Sans elles, plus de réseau du tout : le DHCP, et les voisins en IPv6.
        (
            NEEDED_RULE,
            match is_ipv6 {
                true => vec!["to", "fe80::/10", "lookup", "main"],
                false => vec!["ipproto", "udp", "dport", "67", "lookup", "main"],
            },
        ),
        // Avant le réseau local : son serveur DNS ne doit rien voir. Après Tailscale, qui
        // répond lui-même au sien.
        (DNS_RULE, vec!["dport", "53", "lookup", TABLE]),
        (INTERNET_RULE, vec!["not", "fwmark", MARK, "lookup", TABLE]),
    ]);
    // Tout sauf la route par défaut.
    if allow_lan {
        let lan = vec!["lookup", "main", "suppress_prefixlength", "0"];
        rules.insert(LAN_RULE, lan);
    }
    if has_tailscale {
        // La table de Tailscale, sauf pour son propre trafic chiffré.
        let tailscale = "not fwmark 0x80000/0xff0000 lookup 52 suppress_prefixlength 0";
        rules.insert(TAILSCALE_RULE, tailscale.split(' ').collect());
    }
    rules
}

/// Ce qui passe par le lien en plus des membres : ce que ce PC et ses conteneurs demandent,
/// et les réponses. Rien n'entre sans avoir été demandé.
///
/// `others` : les serveurs des autres liens, dont le trafic chiffré peut y passer.
/// `members` : les adresses dont seuls les groupes décident.
fn exchanges(
    name: &str,
    link: &Link,
    others: &[SocketAddr],
    members: &[IpAddr],
    has_tailscale: bool,
) -> BTreeMap<&'static str, String> {
    let (mut inward, mut outward) = (String::new(), String::new());
    let (from, to) = (format!("iifname \"{name}\""), format!("oifname \"{name}\""));
    let mut forward = format!("{to} jump new_tcp_starts_with_syn\n");
    for server in others {
        let (family, server, port) = parts(server);
        // Sans le lier au tunnel : il continue ailleurs quand le tunnel s'arrête.
        _ = writeln!(
            outward,
            "{to} {family} daddr {server} udp dport {port} accept"
        );
        _ = writeln!(
            inward,
            "{from} {family} saddr {server} udp sport {port} ct direction reply accept"
        );
    }
    for (family, has_family) in [("ip", has_ipv4(link)), ("ip6", has_ipv6(link))] {
        let Some(own) = addresses(&link.addresses, family).filter(|_| has_family) else {
            continue;
        };
        let request = format!("{family} saddr {own} ct direction original");
        let reply = format!("{family} daddr {own} ct direction reply");
        // Le DNS du tunnel peut être un membre, dont le groupe est fermé.
        if let Some(dns) = addresses(&link.full_tunnel.dns, family) {
            let port = "meta l4proto { tcp, udp } th";
            _ = writeln!(
                outward,
                "{to} {family} daddr {dns} {port} dport 53 {request} {ACCEPT}"
            );
            _ = writeln!(
                inward,
                "{from} {family} saddr {dns} {port} sport 53 {reply} {ACCEPT}"
            );
        }
        if has_tailscale {
            // Sans `tailscaled`, ce qui est pour Mes PC ne doit pas aller chez un autre.
            let tailscale = if family == "ip6" {
                TAILSCALE6
            } else {
                TAILSCALE4
            };
            _ = writeln!(outward, "{to} {family} daddr {tailscale} return");
            _ = writeln!(forward, "{to} {family} daddr {tailscale} return");
        }
        if let Some(members) = addresses(members, family) {
            _ = writeln!(outward, "{to} {family} daddr {members} return");
            _ = writeln!(inward, "{from} {family} saddr {members} return");
            _ = writeln!(forward, "{to} {family} daddr {members} return");
            _ = writeln!(forward, "{from} {family} saddr {members} return");
        }
        _ = writeln!(outward, "{to} {request} {ACCEPT}");
        _ = writeln!(inward, "{from} {reply} {ACCEPT}");
        let protocol = if family == "ip6" { "ipv6" } else { "ipv4" };
        // Un conteneur est toujours derrière un pont. Le membre d'un autre lien, non.
        //
        // Sans lier l'échange au tunnel : l'adresse du conteneur ne change pas quand il
        // s'arrête, et un échange UDP sans fin resterait bloqué.
        _ = writeln!(
            forward,
            "{to} meta iifkind \"bridge\" meta nfproto {protocol} ct direction original accept"
        );
        _ = writeln!(
            forward,
            "{from} meta oifkind \"bridge\" meta nfproto {protocol} ct direction reply accept"
        );
    }
    _ = writeln!(outward, "{to} jump icmp_errors");
    _ = writeln!(inward, "{from} jump icmp_errors");
    _ = writeln!(forward, "{to} jump icmp_errors\n{from} jump icmp_errors");
    BTreeMap::from([
        ("tunnel_in", inward),
        ("tunnel_out", outward),
        ("tunnel_forward", forward),
    ])
}

/// Ce qui a encore le droit de passer hors des liens. Tout le reste est refusé.
///
/// `outside` : les interfaces qui mènent hors de ce PC.
fn barrier(
    config: &Config,
    inside: &[(&Prefix, &str)],
    outside: &BTreeSet<&str>,
    lan: Option<&Vec<(&Prefix, &str)>>,
) -> String {
    let ranges = |ranges: &[(&Prefix, &str)]| -> String {
        ranges
            .iter()
            .map(|(range, interface)| {
                let family = family(range);
                format!("oifname \"{interface}\" {family} daddr {range} accept\n")
            })
            .collect()
    };
    let quote = |names: Vec<&str>| set(names.iter().map(|name| format!("\"{name}\"")));
    // Un pont tout neuf, que loquetd n'a pas encore vu, est déjà joignable. Pas un pont qui
    // mène au réseau local.
    let known = if outside.is_empty() {
        String::new()
    } else {
        let outside = quote(outside.iter().copied().collect());
        format!("oifname != {outside} ")
    };
    let bridges = format!(
        "{known}meta oifkind \"bridge\" ip daddr {PRIVATE4} accept\n\
         {known}meta oifkind \"bridge\" ip6 daddr {PRIVATE6} accept\n"
    );
    // Les liens ont leur propre filtrage, et s'arrêtent avec lui.
    let imported = format!("{LINK_PREFIX}*");
    let links = config.links.keys().map(String::as_str);
    let links = links.filter(|link| !is_imported(link));
    let links = links
        .chain([imported.as_str()])
        .chain(config.tailscale.as_deref());
    let links = format!("oifname {} accept\n", quote(links.collect()));

    let mut common = String::new();
    if config.tailscale.is_some() {
        // Une box ne doit pas se faire passer pour un appareil de Mes PC.
        common += &format!(
            "ip daddr {TAILSCALE4} {REJECT}\
             ip6 daddr {TAILSCALE6} {REJECT}"
        );
    }
    common += &ranges(inside);
    // Aussi le DNS chiffré : le serveur DNS du réseau local ne doit rien voir.
    common += &format!("meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} {REJECT}");
    common += &bridges;
    if let Some(lan) = lan {
        common += &ranges(lan);
        common += "ip6 daddr fe80::/10 accept\n";
    }

    let mut out = String::from("oifname \"lo\" accept\n") + &links;
    _ = writeln!(
        out,
        "meta mark {MARK} meta l4proto udp ct label set {ENCRYPTED} accept"
    );
    out += "udp sport 68 udp dport 67 accept\n\
            udp sport 546 udp dport 547 accept\n\
            icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, \
            mld-listener-report, mld-listener-done, mld2-listener-report } accept\n";
    out += &common;
    if lan.is_some() {
        // La recherche d'imprimantes et d'autres appareils : mDNS et SSDP.
        out += "ip daddr { 224.0.0.251, 239.255.255.250, 255.255.255.255 } accept\n\
                ip6 daddr { ff02::fb, ff02::c } accept\n\
                ip protocol igmp accept\n";
    }
    out += REJECT;
    // Après la table de Loquet, qui dit d'abord ce qui passe par les liens.
    let base = |hook: &str, rules: &str| {
        let start = format!("type filter hook {hook} priority filter + 1; policy accept;\n");
        filter::block(hook, &(start + rules))
    };
    let out = base("output", &out);
    let forward = base("forward", &(links + &common + REJECT));
    format!(
        "{}table inet {BARRIER} {{\n{out}{forward}}}\n",
        no_barrier()
    )
}

/// Les deux commandes ne ratent pas, même sans cette table.
fn no_barrier() -> String {
    format!("table inet {BARRIER}\ndelete table inet {BARRIER}\n")
}

const FAMILIES: [&str; 2] = ["-4", "-6"];

/// Une ligne de `ip -json route show`.
#[derive(Deserialize)]
struct ShownRoute {
    dst: String,
    dev: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    /// Absent pour une route posée par `ip`.
    protocol: Option<String>,
}

fn has_family(family: usize) -> bool {
    family == 0 || Path::new("/proc/net/if_inet6").exists()
}

fn shown_routes(family: usize, table: &str) -> io::Result<Vec<ShownRoute>> {
    if !has_family(family) {
        return Ok(Vec::new());
    }
    let shown = Command::new("ip")
        .args([FAMILIES[family], "-json", "route", "show", "table", table])
        .output()?;
    if !shown.status.success() {
        let error = String::from_utf8_lossy(&shown.stderr);
        // Une table n'existe qu'à partir de sa première route.
        if error.contains("does not exist") {
            return Ok(Vec::new());
        }
        return Err(io::Error::other(format!("ip: {}", error.trim())));
    }
    if shown.stdout.trim_ascii().is_empty() {
        return Ok(Vec::new());
    }
    let mut shown: Vec<ShownRoute> = serde_json::from_slice(&shown.stdout)?;
    for route in &mut shown {
        route.dst = canonical(&route.dst);
    }
    Ok(shown)
}

/// `ip` n'affiche pas la longueur d'une adresse seule. Sans la remettre, la même route
/// semblerait à refaire sans fin.
fn canonical(destination: &str) -> String {
    // Rien pour `default`.
    Prefix::parse(destination).map_or_else(|| destination.to_owned(), |range| range.to_string())
}

/// Les adresses des membres des autres liens, telles que les liens les ont prises.
fn members(config: &Config, tunnel: &str, family: usize) -> io::Result<Vec<Route>> {
    let shown = shown_routes(family, "main")?.into_iter();
    Ok(shown
        .filter(|route| {
            let link = route.dev.as_ref().filter(|dev| *dev != tunnel);
            route.protocol.is_none() && link.is_some_and(|link| config.links.contains_key(link))
        })
        .map(|route| (route.dst, route.dev))
        .collect())
}

fn current_routes(family: usize) -> io::Result<BTreeSet<Route>> {
    let shown = shown_routes(family, TABLE)?.into_iter();
    Ok(shown
        .map(|route| (route.dst, route.dev.filter(|_| route.kind.is_none())))
        .collect())
}

/// Les priorités des règles déjà là, parmi les nôtres.
fn current_rules(family: usize) -> io::Result<BTreeSet<u32>> {
    #[derive(Deserialize)]
    struct Shown {
        priority: u32,
    }
    if !has_family(family) {
        return Ok(BTreeSet::new());
    }
    let shown = run("ip", &[FAMILIES[family], "-json", "rule", "show"])?;
    let shown: Vec<Shown> = serde_json::from_slice(&shown.stdout)?;
    let shown = shown.into_iter().map(|rule| rule.priority);
    Ok(shown
        .filter(|priority| (ENCRYPTED_RULE..=INTERNET_RULE).contains(priority))
        .collect())
}

/// Les liens en marche dont le trafic chiffré est marqué ou non.
fn current_marks(config: &Config) -> io::Result<BTreeMap<String, bool>> {
    let shown = run("wg", &["show", "all", "fwmark"])?;
    let shown = String::from_utf8_lossy(&shown.stdout);
    let marks = shown.lines().filter_map(|line| line.split_once('\t'));
    Ok(marks
        .filter(|(name, _)| config.links.contains_key(*name))
        .map(|(name, mark)| (name.to_owned(), mark == MARK))
        .collect())
}

fn mark(config: &Config, marked: &BTreeSet<String>) -> io::Result<()> {
    for (name, is_marked) in current_marks(config)? {
        let wanted = marked.contains(&name);
        if is_marked != wanted {
            let mark = if wanted { MARK } else { "off" };
            run("wg", &["set", &name, "fwmark", mark])?;
        }
    }
    Ok(())
}

fn set_routes(family: usize, wanted: &BTreeSet<Route>) -> io::Result<()> {
    if !has_family(family) {
        return Ok(());
    }
    let mut failure = Ok(());
    for route @ (destination, interface) in wanted.difference(&current_routes(family)?) {
        let mut arguments = vec![FAMILIES[family], "route", "replace"];
        match interface {
            Some(interface) => arguments.extend([destination, "dev", interface]),
            // Après toutes les autres.
            None => arguments.extend(["unreachable", destination, "metric", "4278198272"]),
        }
        arguments.extend(["table", TABLE]);
        if let Err(error) = run("ip", &arguments) {
            // Un pont de Docker peut disparaître entre-temps : le reste compte plus.
            match route.0.as_str() {
                "default" => failure = Err(error),
                _ => eprintln!("{destination}: {error}"),
            }
        }
    }
    for (destination, interface) in current_routes(family)?.difference(wanted) {
        let mut arguments = vec![FAMILIES[family], "route", "del"];
        match interface {
            Some(interface) => arguments.extend([destination, "dev", interface]),
            None => arguments.extend(["unreachable", destination]),
        }
        arguments.extend(["table", TABLE]);
        if let Err(error) = run("ip", &arguments) {
            eprintln!("{destination}: {error}");
        }
    }
    failure
}

fn set_rules(family: usize, wanted: &BTreeMap<u32, Rule>) -> io::Result<()> {
    let current = current_rules(family)?;
    // La dernière règle est celle qui envoie tout dans le tunnel : elle part en premier et
    // arrive en dernier.
    for priority in current.iter().rev() {
        if !wanted.contains_key(priority) {
            let priority = priority.to_string();
            run(
                "ip",
                &[FAMILIES[family], "rule", "del", "priority", &priority],
            )?;
        }
    }
    if !has_family(family) {
        return Ok(());
    }
    for (priority, rule) in wanted {
        if !current.contains(priority) {
            let priority = priority.to_string();
            let start = [FAMILIES[family], "rule", "add", "priority", &priority];
            run("ip", &[&start, rule.as_slice()].concat())?;
        }
    }
    Ok(())
}

/// Met le noyau d'accord avec ce tunnel, ou sans aucun. Les liens sont déjà réglés.
/// `is_new` : le propriétaire vient de le demander. C'est alors à lui de lancer le suivi.
pub fn apply(
    config: &Config,
    network: &Network,
    tunnel: Option<&Tunnel>,
    is_new: bool,
) -> io::Result<()> {
    let Some(tunnel) = tunnel else {
        return remove(config);
    };
    // D'abord : la suite doit pouvoir être défaite, même après une panne.
    replace_file(&state_file(), &serde_json::to_vec(tunnel)?)?;
    if is_new {
        remove_file(&health_file())?;
    }
    let plan = Plan::new(config, network, tunnel, None)?;
    let is_loaded = filter::is_loaded()?;

    // Un rechargement ne doit pas perdre ces règles, même si la suite échoue.
    replace_file(&rules_file(), plan.filter.as_bytes())?;
    let mut result = block(plan.barrier.as_deref());
    if is_loaded {
        result = result.and(load(&plan.filter));
    }
    result = result.and(mark(config, &plan.marked));
    for (family, routes) in plan.routes.iter().enumerate() {
        result = result.and(set_routes(family, routes));
    }
    for (family, rules) in plan.rules.iter().enumerate() {
        result = result.and(set_rules(family, rules));
    }
    // Jamais de lien sans filtrage : le démarrer relancerait aussi le pare-feu.
    if plan.accepted.is_none() && is_loaded && config.links.contains_key(&tunnel.link) {
        result = result.and(links::launch(&tunnel.link));
    }
    result
}

/// Laisse passer le trafic chiffré d'un lien vers la nouvelle adresse de son serveur, avant le
/// premier paquet : il serait sinon pris pour du trafic du tunnel, et resterait bloqué quand
/// le tunnel s'éteint.
pub fn expect(
    config: &Config,
    network: &Network,
    tunnel: &Tunnel,
    link: &str,
    server: SocketAddr,
) -> io::Result<()> {
    let plan = Plan::new(config, network, tunnel, Some((link, server)))?;
    replace_file(&rules_file(), plan.filter.as_bytes())?;
    if filter::is_loaded()? {
        load(&plan.filter)?;
    }
    Ok(())
}

/// Lance ou arrête le suivi, sans attendre : systemd-resolved peut être bloqué, et la
/// coupure d'urgence ne doit pas attendre avec lui.
pub fn follow(is_on: bool) -> io::Result<()> {
    let verb = if is_on { "start" } else { "stop" };
    run("systemctl", &[verb, "--no-block", WATCH_UNIT]).map(drop)
}

/// Le DNS est réglé, ou rendu, quand le suivi a fini de démarrer ou de s'arrêter.
pub fn wait_for_dns(timeout: Duration) {
    let start = Instant::now();
    let show = ["show", "--property=Job", "--value", WATCH_UNIT];
    // Vide, ou zéro selon la version, sans travail en cours.
    let is_done = |job: Output| matches!(job.stdout.trim_ascii(), b"" | b"0");
    while !run("systemctl", &show).is_ok_and(is_done) {
        if start.elapsed() > timeout {
            eprintln!("the DNS is not set yet");
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Le blocage, ou aucun. Un fichier le rend si tout le pare-feu est vidé.
fn block(barrier: Option<&str>) -> io::Result<()> {
    let Some(barrier) = barrier else {
        filter::load(&no_barrier())?;
        return remove_file(&barrier_file());
    };
    replace_file(&barrier_file(), barrier.as_bytes())?;
    filter::load(barrier)
}

pub fn is_blocking() -> io::Result<bool> {
    let table = Command::new("nft")
        .args(["list", "table", "inet", BARRIER])
        .output()?;
    Ok(table.status.success())
}

/// Enlève tout, même si une étape échoue.
pub fn remove(config: &Config) -> io::Result<()> {
    if !state_file().try_exists()? {
        return Ok(());
    }
    let mut result = Ok(());
    for family in [0, 1] {
        result = result.and(set_rules(family, &BTreeMap::new()));
        result = result.and(set_routes(family, &BTreeSet::new()));
    }
    result = result.and(mark(config, &BTreeSet::new()));
    remove_file(&rules_file())?;
    if filter::is_loaded()? {
        result = result.and(load(""));
    }
    result = result.and(block(None));
    remove_file(&health_file())?;
    result.and(remove_file(&state_file()))
}

fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Remplace d'un coup le contenu de nos chaînes.
fn load(filled: &str) -> io::Result<()> {
    let flush = CHAINS.map(|chain| format!("flush chain inet loquet {chain}\n"));
    let flush = flush.concat();
    filter::load(&format!("{flush}table inet loquet {{\n{filled}}}\n"))
}

/// Vrai si rien n'est à refaire. Après un changement de réseau, ou le retour du lien.
pub fn is_applied(config: &Config, network: &Network, tunnel: Option<&Tunnel>) -> io::Result<bool> {
    let Some(tunnel) = tunnel else {
        return Ok(!state_file().try_exists()?);
    };
    let plan = Plan::new(config, network, tunnel, None)?;
    let filter = fs::read(rules_file()).unwrap_or_default();
    let Some((name, internet)) = &plan.accepted else {
        return Ok(false);
    };
    let accepted = run("wg", &["show", name, "allowed-ips"])?;
    let accepted = String::from_utf8_lossy(&accepted.stdout);
    let accepted: Vec<&str> = accepted.split_whitespace().collect();
    let accepts = internet.iter().all(|all| accepted.contains(all));
    let marks = current_marks(config)?.into_iter();
    let mut wrong = marks.filter(|(name, is_marked)| plan.marked.contains(name) != *is_marked);
    if filter != plan.filter.as_bytes() || !accepts || wrong.next().is_some() {
        return Ok(false);
    }
    let barrier = fs::read(barrier_file()).unwrap_or_default();
    if barrier != plan.barrier.as_deref().unwrap_or_default().as_bytes()
        || is_blocking()? != plan.barrier.is_some()
    {
        return Ok(false);
    }
    for (family, routes) in plan
        .routes
        .iter()
        .enumerate()
        .filter(|(f, _)| has_family(*f))
    {
        let rules = &plan.rules[family];
        if current_routes(family)? != *routes || !current_rules(family)?.iter().eq(rules.keys()) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_addresses_are_ranges() {
        for (shown, kept) in [
            ("10.233.1.2", "10.233.1.2/32"),
            ("10.233.1.2/32", "10.233.1.2/32"),
            ("fd91::2", "fd91::2/128"),
            ("172.17.0.0/16", "172.17.0.0/16"),
            ("default", "default"),
        ] {
            assert_eq!(canonical(shown), kept);
        }
    }
}
