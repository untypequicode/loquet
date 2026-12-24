//! Les adresses qui passent par chaque lien : celles des membres des groupes
//! permanents, de ce qui est ouvert et de Mes PC, et elles seules.

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

use loquet::protocol::{Group, Scope};

use crate::{
    Config,
    access::{Via, grants},
    filter::{RUNTIME_DIR, replace_file},
    imports::{self, is_imported},
    network::Network,
    openings::Openings,
    own_devices,
    store::Store,
    tunnel::{self, Tunnel},
};

/// Met à jour les liens sans les couper. Un lien arrêté lira ses adresses dans
/// [`RUNTIME_DIR`] quand il montera. Un lien importé démarre et s'arrête au besoin.
/// `config` et `groups` : sans les adresses désactivées.
pub fn update(
    config: &Config,
    groups: &[Group],
    openings: &Openings,
    tunnel: Option<&Tunnel>,
) -> io::Result<()> {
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
        // Le tunnel complet sert même sans membre, et démarre lui-même son lien.
        let is_tunnel = tunnel.is_some_and(|tunnel| tunnel.link == *name);
        let is_unused = addresses.is_empty() && !is_tunnel;
        if is_imported(name) && !is_tunnel {
            let list = if is_unused { &mut unused } else { &mut used };
            list.push(name.as_str());
        }
        if is_running(name) && !(is_imported(name) && is_unused) {
            running.push((name, link, addresses));
        }
    }
    // Un lien en panne ne doit pas empêcher de mettre à jour les autres.
    let mut result = Ok(());
    for (name, link, addresses) in running {
        let is_tunnel = tunnel.is_some_and(|tunnel| tunnel.link == *name);
        let internet = if is_tunnel {
            tunnel::internet(link)
        } else {
            Vec::new()
        };
        if let Err(error) = route(name, &link.public_key, &addresses, &internet) {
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
pub fn start(config: &Config, store: &Store, name: &str, server_key: &str) -> io::Result<()> {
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
    route(name, server_key, &addresses, &[])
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

/// `internet` : ce que le tunnel complet accepte aussi. Ses routes sont dans une autre table.
fn route(
    name: &str,
    server_key: &str,
    addresses: &BTreeSet<IpAddr>,
    internet: &[&str],
) -> io::Result<()> {
    let prefixes: Vec<String> = addresses.iter().map(host_prefix).collect();
    let allowed: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    let allowed = [&allowed, internet].concat().join(",");
    run(
        "wg",
        &["set", name, "peer", server_key, "allowed-ips", &allowed],
    )?;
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
            if !address
                .parse()
                .is_ok_and(|address| addresses.contains(&address))
            {
                run("ip", &[family, "route", "del", prefix, "dev", name])?;
            }
        }
    }
    Ok(())
}

/// Le service qui monte ce lien.
pub fn unit(link: &str) -> String {
    if is_imported(link) {
        format!("loquet-imported-link@{link}.service")
    } else {
        format!("loquet-link-{link}.service")
    }
}

/// Vrai si le pare-feu est en train de s'arrêter. Démarrer un lien annulerait cet arrêt :
/// il a besoin de lui.
pub fn is_firewall_stopping() -> io::Result<bool> {
    let jobs = run("systemctl", &["list-jobs", "--no-legend"])?;
    let jobs = String::from_utf8_lossy(&jobs.stdout);
    let mut jobs = jobs.lines().map(|job| job.split_whitespace().skip(1));
    Ok(jobs.any(|mut job| job.next() == Some("nftables.service") && job.next() == Some("stop")))
}

/// Démarre un lien arrêté, sans attendre. Démarrer son service ne ferait rien si seule
/// son interface a disparu. Après un échec, systemd réessaie déjà.
pub fn launch(link: &str) -> io::Result<()> {
    if is_firewall_stopping()? {
        return Ok(());
    }
    let unit = unit(link);
    let state = Command::new("systemctl")
        .args(["is-active", &unit])
        .output()?;
    let verb = match state.stdout.trim_ascii() {
        b"activating" => return Ok(()),
        b"active" => "restart",
        _ => "start",
    };
    run("systemctl", &[verb, "--no-block", &unit]).map(drop)
}

pub fn stop(link: &str) -> io::Result<()> {
    run("systemctl", &["stop", "--no-block", &unit(link)]).map(drop)
}

/// Faux si le lien n'est pas en marche après ce temps.
pub fn wait_until_running(link: &str, timeout: Duration) -> bool {
    let start = Instant::now();
    while !is_running(link) {
        if start.elapsed() > timeout {
            return false;
        }
        thread::sleep(Duration::from_millis(100));
    }
    true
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
