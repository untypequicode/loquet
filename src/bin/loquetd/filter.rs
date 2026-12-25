//! Les règles nftables des groupes. La table et son blocage de base viennent de
//! `nix/filter.nix`, qui charge aussi les règles des groupes permanents.
//!
//! Les ouvertures et les fermetures sont aussi écrites dans [`RUNTIME_DIR`], que la
//! table inclut : un rechargement du pare-feu les garde, même sans loquetd.

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs,
    io::{self, Write as _},
    net::IpAddr,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use loquet::protocol::{Access, Group, Ports, Scope};
use loquet_control::PORT;

use crate::{
    Config,
    access::{Grant, grants},
    lockdown,
    openings::{Openings, now},
    own_devices, published, relay_sync,
};

/// Le même chemin que dans le module NixOS. Effacé au redémarrage.
pub const RUNTIME_DIR: &str = "/run/loquetd";

/// Accepte, et retient que l'échange passe par un lien. Dans `nix/filter.nix`.
pub const ACCEPT: &str = "goto accept_own_device";

/// Les règles d'un ensemble d'autorisations dans une chaîne.
pub type Rules = fn(&Config, &[Grant]) -> String;

/// La fin du nom des chaînes, et ce qui les remplit.
pub const CHAINS: [(&str, Rules); 3] = [
    ("in", |config, grants| rules(config, grants, Side::In)),
    ("out", |config, grants| rules(config, grants, Side::Out)),
    ("forward", published::rules),
];

#[derive(Clone, Copy, PartialEq)]
enum Side {
    /// Ce qui arrive des membres : leurs demandes, et leurs réponses.
    In,
    Out,
}

/// Les règles des groupes permanents et celles de Mes PC par WireGuard, à inclure dans la
/// table de `nix/filter.nix`. Rien ne modifie ces dernières ensuite.
pub fn permanent_rules(config: &Config) -> String {
    let mut own = own_devices::grants(config);
    own.extend(own_devices::carried(config));
    let mut text = String::new();
    for (suffix, rules) in CHAINS {
        text += &block(&format!("own_wireguard_{suffix}"), &rules(config, &own));
        let mut jumps = String::new();
        for group in &config.groups {
            let chain = &config.chains[&group.name];
            // Le joker évite une erreur si le fichier n'existe pas.
            let closed = format!("include \"{RUNTIME_DIR}/closed/{chain}.nf[t]\"\n");
            let rules = closed + &rules(config, &whole(group));
            text += &block(&format!("{chain}_{suffix}"), &rules);
            _ = writeln!(jumps, "jump {chain}_{suffix}");
        }
        text += &block(&format!("permanent_{suffix}"), &jumps);
    }
    text
}

/// Tout ce que donne un groupe permanent.
fn whole(group: &Group) -> Vec<Grant> {
    grants(group, &Scope::default(), None)
}

/// Écrit l'état pour les prochains chargements du pare-feu, puis l'applique.
/// `groups` : sans les adresses désactivées.
pub fn enforce(
    config: &Config,
    groups: &[Group],
    openings: &Openings,
    locked: bool,
) -> io::Result<()> {
    let grants = openings.grants(groups);
    let mut opened: String = CHAINS
        .iter()
        .map(|(suffix, rules)| block(&format!("openings_{suffix}"), &rules(config, &grants)))
        .collect();
    opened += &relay_rules(config);
    opened += &openings.shares.rules(config, groups);

    let runtime = Path::new(RUNTIME_DIR);
    fs::create_dir_all(runtime.join("closed"))?;
    replace_file(&runtime.join("openings.nft"), opened.as_bytes())?;
    for group in groups.iter().filter(|group| group.permanent) {
        let chain = &config.chains[&group.name];
        let closed = runtime.join(format!("closed/{chain}.nft"));
        if openings.is_restricted_now(group) {
            replace_file(&closed, b"return\n")?;
        } else if let Err(error) = fs::remove_file(closed)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
    }

    lockdown::write_rules(locked)?;

    // Sans la table, le pare-feu est arrêté et les liens aussi.
    if !is_loaded()? {
        return Ok(());
    }

    let (mut create, mut flush, mut fill) = (String::new(), String::new(), opened);
    for (suffix, rules) in CHAINS {
        for group in groups.iter().filter(|group| group.permanent) {
            let chain = format!("{}_{suffix}", config.chains[&group.name]);
            create += &block(&chain, "");
            _ = writeln!(flush, "flush chain inet loquet {chain}");
            if !openings.is_restricted_now(group) {
                fill += &block(&chain, &rules(config, &whole(group)));
            }
        }
        _ = writeln!(flush, "flush chain inet loquet openings_{suffix}");
    }
    for chain in ["shares_in", "shares_out", "shares_elsewhere"] {
        create += &block(chain, "");
        _ = writeln!(flush, "flush chain inet loquet {chain}");
    }
    let lockdown = lockdown::transaction(locked);
    load(&format!(
        "table inet loquet {{\n{create}}}\n{flush}table inet loquet {{\n{fill}}}\n{lockdown}"
    ))
}

pub fn is_loaded() -> io::Result<bool> {
    let table = Command::new("nft")
        .args(["list", "chain", "inet", "loquet", "openings_in"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(table.success())
}

/// Une seule transaction : tout est appliqué, ou rien.
pub fn load(commands: &str) -> io::Result<()> {
    let mut nft = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = nft.stdin.take().expect("stdin is piped");
    let written = stdin.write_all(commands.as_bytes());
    drop(stdin);
    let output = nft.wait_with_output()?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(error.trim().to_owned()));
    }
    written
}

/// Un lecteur voit l'ancien contenu ou le nouveau, jamais un mélange.
pub fn replace_file(path: &Path, content: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, content)?;
    fs::rename(temporary, path)
}

pub fn block(chain: &str, rules: &str) -> String {
    format!("chain {chain} {{\n{rules}}}\n")
}

/// Chaque paquet est comparé aux autorisations, réponses comprises : retirer une
/// autorisation coupe donc aussi les connexions en cours.
fn rules(config: &Config, grants: &[Grant], side: Side) -> String {
    let mut text = String::new();
    for grant in grants {
        let Some((name, own)) = config.interface(&grant.via) else {
            continue;
        };
        let deadline = grant.until.map(deadline).unwrap_or_default();
        // Les demandes des membres, puis leurs réponses aux nôtres.
        let (requests, replies) = match side {
            Side::In => (&grant.incoming, &grant.outgoing),
            Side::Out => (&grant.outgoing, &grant.incoming),
        };
        for family in ["ip", "ip6"] {
            let (own, devices) = (addresses(own, family), addresses(&grant.devices, family));
            let (Some(own), Some(devices)) = (own, devices) else {
                continue;
            };
            let matches = match side {
                Side::In => {
                    format!("iifname \"{name}\" {family} saddr {devices} {family} daddr {own}")
                }
                Side::Out => {
                    format!("oifname \"{name}\" {family} saddr {own} {family} daddr {devices}")
                }
            } + &deadline;
            let verdict = if grant.stays_on_link {
                ACCEPT
            } else {
                "accept"
            };
            for accepted in accept("original", "dport", requests)
                .into_iter()
                .chain(accept("reply", "sport", replies))
            {
                _ = writeln!(text, "{matches} {accepted} {verdict}");
            }
            if let Some(page) = config.member_page.filter(|_| grant.shows_page()) {
                let (direction, port) = match side {
                    Side::In => ("original", "dport"),
                    Side::Out => ("reply", "sport"),
                };
                let page = format!("ct direction {direction} tcp {port} {page}");
                _ = writeln!(text, "{matches} {page} {verdict}");
            }
            _ = writeln!(text, "{matches} jump icmp_errors");
            if grant.ping {
                _ = writeln!(text, "{matches} jump ping");
            }
        }
    }
    text
}

/// Les demandes de `loquet-relay-sync` aux relais, et leurs réponses. Un relais ne peut rien demander à
/// ce PC, et aucun autre programme ne peut lui parler au nom de ce PC.
fn relay_rules(config: &Config) -> String {
    let (mut requests, mut replies) = (String::new(), String::new());
    let account = match relay_sync::account() {
        Ok(account) => account,
        Err(error) => {
            eprintln!("relays: {error}");
            return String::new();
        }
    };
    for (name, link) in &config.links {
        let (Some(control), [own, ..]) = (link.control, link.addresses.as_slice()) else {
            continue;
        };
        _ = writeln!(
            requests,
            "oifname \"{name}\" ip saddr {own} ip daddr {control} udp dport {PORT} \
             meta skuid {account} ct direction original {ACCEPT}"
        );
        _ = writeln!(
            replies,
            "iifname \"{name}\" ip saddr {control} ip daddr {own} udp sport {PORT} \
             ct direction reply {ACCEPT}"
        );
    }
    block("openings_out", &requests) + &block("openings_in", &replies)
}

/// Le noyau compare l'heure à chaque paquet : l'accès expire sans loquetd, et le
/// temps de veille compte. `loquet-refresh` refait le calcul quand l'heure est réglée.
pub fn deadline(until: Duration) -> String {
    let left = until.saturating_sub(now());
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_add(left);
    format!(" meta time < {}", time.as_secs())
}

/// `port` : `dport` vers le service, `sport` pour ses réponses.
fn accept(direction: &str, port: &str, access: &Access) -> Vec<String> {
    match access {
        Access::All => vec![format!("ct direction {direction}")],
        Access::Only(Ports { tcp, udp, .. }) => [("tcp", tcp), ("udp", udp)]
            .into_iter()
            .filter(|(_, ranges)| !ranges.is_empty())
            .map(|(protocol, ranges)| {
                let ranges = set(ranges);
                format!("ct direction {direction} {protocol} {port} {ranges}")
            })
            .collect(),
    }
}

pub fn addresses(addresses: &[IpAddr], family: &str) -> Option<String> {
    let addresses: BTreeSet<&IpAddr> = addresses
        .iter()
        .filter(|address| address.is_ipv6() == (family == "ip6"))
        .collect();
    (!addresses.is_empty()).then(|| set(addresses))
}

pub fn set(elements: impl IntoIterator<Item = impl ToString>) -> String {
    let elements: Vec<String> = elements.into_iter().map(|e| e.to_string()).collect();
    format!("{{ {} }}", elements.join(", "))
}
