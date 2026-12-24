//! Les adresses qui passent par chaque lien : celles des membres des groupes
//! permanents, de ce qui est ouvert et de Mes PC, et elles seules.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use loquet::protocol::{Group, Scope};

use crate::{
    Config, Link,
    access::{Via, grants},
    filter::{RUNTIME_DIR, replace_file},
    imports::{self, is_imported},
    network::Network,
    openings::Openings,
    own_devices,
    store::Store,
};

/// Met à jour les liens sans les couper. Un lien arrêté lira ses adresses dans
/// [`RUNTIME_DIR`] quand il montera. Un lien importé démarre et s'arrête au besoin. Celui qui
/// ne sert qu'à parler à son relais suit [`crate::relays::follow`].
/// `config` et `groups` : sans les adresses désactivées.
pub fn update(config: &Config, groups: &[Group], openings: &Openings) -> io::Result<()> {
    let mut grants_now = openings.grants(groups);
    let whole = Scope::default();
    let permanent = groups.iter().filter(|group| group.permanent);
    grants_now.extend(permanent.flat_map(|group| grants(group, &whole, None)));
    grants_now.extend(own_devices::grants(config));

    fs::create_dir_all(directory())?;
    let lock = File::create(lock_file())?;
    lock.lock()?;
    let (mut used, mut unused, mut running) = (Vec::new(), Vec::new(), Vec::new());
    for (name, link) in &config.links {
        let addresses: BTreeSet<IpAddr> = grants_now
            .iter()
            .filter(|grant| matches!(&grant.via, Via::Wireguard(link) if link == name))
            .flat_map(|grant| &grant.devices)
            .filter(|device| {
                let mut own = link.addresses.iter();
                own.any(|own| own.is_ipv6() == device.is_ipv6())
            })
            .copied()
            .collect();
        let prefixes: Vec<String> = addresses.iter().map(host_prefix).collect();
        replace_file(&directory().join(name), prefixes.join("\n").as_bytes())?;
        if is_imported(name) {
            if !addresses.is_empty() {
                used.push(name.as_str());
            } else if !link.is_pending {
                unused.push(name.as_str());
            }
        }
        if is_running(name) && !unused.contains(&name.as_str()) {
            running.push((name, link, addresses));
        }
    }
    // Un lien en panne ne doit pas empêcher de mettre à jour les autres.
    let mut result = Ok(());
    for (name, link, addresses) in running {
        if let Err(error) = route(name, link, &addresses) {
            result = Err(io::Error::other(format!("{name}: {error}")));
        }
    }
    drop(lock);

    if used.is_empty() && unused.is_empty() {
        return result;
    }
    let until = grants_now
        .iter()
        .filter(|grant| matches!(&grant.via, Via::Wireguard(link) if used.contains(&link.as_str())))
        .filter_map(|grant| grant.until)
        .min();
    imports::follow(&used, &unused, until).and(result)
}

/// Active un lien importé qui vient d'être créé, avec ses adresses du moment.
pub fn start(config: &Config, store: &Store, name: &str, mut link: Link) -> io::Result<()> {
    // [`update`] change les adresses avant de regarder si le lien est actif : avec ce
    // verrou, l'un des deux voit toujours les dernières.
    let lock = File::open(lock_file())?;
    lock.lock()?;
    run("ip", &["link", "set", "dev", name, "up"])?;
    // Le noyau connaît maintenant l'adresse du serveur, même donné par son nom.
    let network = Network::read(config, store);
    let addresses = fs::read_to_string(directory().join(name))?
        .lines()
        .filter_map(|prefix| prefix.split('/').next()?.parse().ok())
        .filter(|address| network.forbids(Some(name), address).is_none())
        .collect();
    link.control
        .take_if(|_| network.forbids_relay(name).is_some());
    route(name, &link, &addresses)
}

fn directory() -> PathBuf {
    Path::new(RUNTIME_DIR).join("links")
}

fn lock_file() -> PathBuf {
    Path::new(RUNTIME_DIR).join("links.lock")
}

/// Un lien importé existe avant d'être actif, le temps de joindre son serveur.
pub fn is_running(name: &str) -> bool {
    const IFF_UP: u32 = 1;
    let flags = fs::read_to_string(format!("/sys/class/net/{name}/flags")).unwrap_or_default();
    let flags = flags.trim().trim_start_matches("0x");
    u32::from_str_radix(flags, 16).is_ok_and(|flags| flags & IFF_UP != 0)
}

fn route(name: &str, link: &Link, addresses: &BTreeSet<IpAddr>) -> io::Result<()> {
    // Un relais ne reçoit aucune adresse, sinon la sienne : seuls les appareils au-delà en ont.
    let peers = link.peers.iter().flatten();
    let keys = peers.map(|peer| peer.public_key.as_str());
    let keys = keys.chain([link.public_key.as_str()]);
    let mut allowed: BTreeMap<&str, Vec<String>> = keys.map(|key| (key, Vec::new())).collect();
    let mut prefixes = Vec::new();
    if let Some(control) = &link.control {
        let relay = allowed.entry(&link.public_key).or_default();
        relay.push(host_prefix(control));
        prefixes.push(host_prefix(control));
    }
    for address in addresses {
        if let Some(key) = link.key_for(address) {
            allowed.entry(key).or_default().push(host_prefix(address));
            prefixes.push(host_prefix(address));
        }
    }
    if is_imported(name) && link.peers.is_some() {
        follow_peers(name, &link.public_key, allowed.keys().copied().collect())?;
    }
    for (key, allowed) in allowed {
        let allowed = allowed.join(",");
        run("wg", &["set", name, "peer", key, "allowed-ips", &allowed])?;
    }
    if link.peers.is_some() {
        call_relay(name, &link.public_key)?;
    }
    for prefix in &prefixes {
        run("ip", &["route", "replace", prefix, "dev", name])?;
    }
    for family in ["-4", "-6"] {
        // `boot` : les routes posées par `ip`, pas celles du noyau.
        let shown = run(
            "ip",
            &[family, "route", "show", "dev", name, "proto", "boot"],
        )?;
        for line in String::from_utf8_lossy(&shown.stdout).lines() {
            let Some(prefix) = line.split_whitespace().next() else {
                continue;
            };
            let address = prefix.split('/').next().unwrap_or(prefix);
            let is_kept = address
                .parse()
                .is_ok_and(|address| prefixes.contains(&host_prefix(&address)));
            if !is_kept {
                run("ip", &[family, "route", "del", prefix, "dev", name])?;
            }
        }
    }
    Ok(())
}

/// Ajoute au lien les appareils arrivés par le relais, et en retire les autres. NixOS connaît
/// ceux des siens dès le démarrage du lien.
fn follow_peers(name: &str, relay: &str, wanted: BTreeSet<&str>) -> io::Result<()> {
    let shown = run("wg", &["show", name, "endpoints"])?;
    let shown = String::from_utf8_lossy(&shown.stdout);
    let known: BTreeMap<&str, &str> = shown
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .collect();
    // L'adresse que le noyau a trouvée, et non un nom à chercher encore.
    let endpoint = known.get(relay).filter(|endpoint| **endpoint != "(none)");
    for key in &wanted {
        if let Some(endpoint) = endpoint
            && known.get(key) != Some(endpoint)
        {
            run("wg", &["set", name, "peer", key, "endpoint", endpoint])?;
        }
    }
    for key in known.keys().filter(|key| !wanted.contains(*key)) {
        run("wg", &["set", name, "peer", key, "remove"])?;
    }
    Ok(())
}

/// Fait signe au relais sans attendre le prochain maintien de connexion : ce PC a peut-être
/// changé de réseau, et personne ne peut le joindre avant. Le noyau envoie ce message quand
/// le maintien devient actif.
fn call_relay(name: &str, key: &str) -> io::Result<()> {
    for seconds in ["0", "25"] {
        let keepalive = ["set", name, "peer", key, "persistent-keepalive", seconds];
        run("wg", &keepalive)?;
    }
    Ok(())
}

pub fn host_prefix(address: &IpAddr) -> String {
    format!("{address}/{}", if address.is_ipv6() { 128 } else { 32 })
}

pub fn run(program: &str, arguments: &[&str]) -> io::Result<Output> {
    let output = Command::new(program).args(arguments).output()?;
    if output.status.success() {
        Ok(output)
    } else {
        let error = String::from_utf8_lossy(&output.stderr);
        Err(io::Error::other(format!("{program}: {}", error.trim())))
    }
}
