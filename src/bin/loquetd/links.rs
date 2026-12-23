//! Les adresses qui passent par chaque lien : celles des membres des groupes
//! permanents et de ce qui est ouvert, et elles seules.

use std::{
    collections::BTreeSet,
    fs, io,
    net::IpAddr,
    path::Path,
    process::{Command, Output},
};

use loquet::protocol::{Group, Scope};

use crate::{
    Config, Link,
    access::grants,
    filter::{RUNTIME_DIR, replace_file},
    openings::Openings,
};

/// Met à jour les liens sans les couper. Un lien arrêté lira ses adresses dans
/// [`RUNTIME_DIR`] quand il montera. `groups` : sans les adresses désactivées.
pub fn update(config: &Config, groups: &[Group], openings: &Openings) -> io::Result<()> {
    let mut grants_now = openings.grants(groups);
    let whole = Scope::default();
    let permanent = groups.iter().filter(|group| group.permanent);
    grants_now.extend(permanent.flat_map(|group| grants(group, &whole, None)));

    let directory = Path::new(RUNTIME_DIR).join("links");
    fs::create_dir_all(&directory)?;
    for (name, link) in &config.links {
        let addresses: BTreeSet<IpAddr> = grants_now
            .iter()
            .filter(|grant| grant.link == *name)
            .flat_map(|grant| &grant.devices)
            .filter(|device| {
                let mut own = link.addresses.iter();
                own.any(|own| own.is_ipv6() == device.is_ipv6())
            })
            .copied()
            .collect();
        let prefixes: Vec<String> = addresses.iter().map(host_prefix).collect();
        replace_file(&directory.join(name), prefixes.join("\n").as_bytes())?;
        if Path::new("/sys/class/net").join(name).exists() {
            route(name, link, &addresses, &prefixes)?;
        }
    }
    Ok(())
}

fn route(
    name: &str,
    link: &Link,
    addresses: &BTreeSet<IpAddr>,
    prefixes: &[String],
) -> io::Result<()> {
    let allowed = prefixes.join(",");
    let peer = ["set", name, "peer", &link.public_key];
    run("wg", &[&peer[..], &["allowed-ips", &allowed]].concat())?;
    for prefix in prefixes {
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
