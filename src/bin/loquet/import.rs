//! L'import d'une config WireGuard : lire le fichier, ne garder que ce qui sert, et
//! dire ce qui change. Aucun message ne répète le contenu du fichier, qui peut être
//! une clé mal placée.

use std::{
    fs::{self, File},
    io::{self, BufRead, IsTerminal, Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
};

use loquet::{
    protocol::{Request, Response},
    wireguard::{Carries, Endpoint, Key, Mtu, SecretKey, WireguardConfig, link_name},
};

use crate::{ask, join, messages::Messages};

/// Bien plus qu'une config ne peut en faire.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

const HOOKS: [&str; 4] = ["PreUp", "PostUp", "PreDown", "PostDown"];

/// Le reste de ce que `wg-quick` connaît, et que Loquet ne garde pas. Du DNS, seulement
/// les noms de domaine.
const DROPPED: [&str; 5] = ["DNS", "ListenPort", "FwMark", "Table", "SaveConfig"];

pub enum ConfigError {
    /// Le numéro de la ligne.
    Unreadable(usize),
    InvalidValue(usize, &'static str),
    SecondServer(usize),
    Missing(&'static str),
}

/// Une config lue, prête à importer.
pub struct Import {
    pub link: String,
    /// Le fichier lu, dont le chemin est complet.
    pub path: PathBuf,
    /// Ce qui est gardé, remplacé et retiré.
    pub summary: Vec<String>,
    pub request: Request,
}

pub fn read(file: &str, name: Option<&str>, messages: &Messages) -> Result<Import, String> {
    let name = match name {
        Some(name) => name.to_owned(),
        None => Path::new(file)
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default(),
    };
    let link = link_name(&name).ok_or_else(|| messages.bad_link_name(&name))?;
    let (path, config, removed) = load(file, messages)?;
    Ok(Import {
        path,
        summary: summary(&config, &removed, messages),
        request: Request::Import {
            link: link.clone(),
            config,
        },
        link,
    })
}

/// Le chemin complet, ce qui sert, et les noms de ce qui est retiré.
pub fn load(
    file: &str,
    messages: &Messages,
) -> Result<(PathBuf, WireguardConfig, Vec<&'static str>), String> {
    let unreadable = |error: io::Error| format!("{file} : {error}");
    let path = fs::canonicalize(file).map_err(unreadable)?;
    let mut text = String::new();
    File::open(&path)
        .and_then(|file| file.take(MAX_FILE_BYTES).read_to_string(&mut text))
        .map_err(unreadable)?;
    let (config, removed) = parse(&text).map_err(|error| messages.config_error(&error))?;
    Ok((path, config, removed))
}

/// Crée le lien. Ce qu'il faut afficher ensuite.
pub fn import(file: &str, name: Option<&str>, messages: &Messages) -> Result<String, String> {
    let Import {
        link,
        path,
        summary: mut lines,
        request,
    } = read(file, name, messages)?;
    let carries_internet =
        matches!(&request, Request::Import { config, .. } if config.carries.ipv4);
    match ask(&request, messages)? {
        Response::Changed { .. } => {}
        Response::Refused(refusal) => return Err(messages.refusal(&refusal)),
        _ => return Err(messages.version_mismatch.to_owned()),
    }
    lines.insert(0, messages.link_created.replace("{}", &link));
    if carries_internet {
        lines.insert(1, messages.can_carry_internet.replace("{}", &link));
    }
    lines.push(String::new());
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        let mut output = io::stdout();
        // Affiché avant la question, qui porte dessus.
        _ = writeln!(output, "{}", lines.join("\n"));
        delete_if_agreed(&path, messages)
    } else {
        lines.push(original_left(&path, messages));
        Ok(lines.join("\n"))
    }
}

pub fn original_left(path: &Path, messages: &Messages) -> String {
    let path = path.display().to_string();
    messages.original_left.replace("{}", &path)
}

pub fn delete_if_agreed(path: &Path, messages: &Messages) -> Result<String, String> {
    let shown = path.display().to_string();
    print!("{} ", messages.delete_original.replace("{}", &shown));
    let mut answer = String::new();
    // Sans réponse lisible, rien n'est supprimé.
    _ = io::stdout().flush();
    _ = io::stdin().lock().read_line(&mut answer);
    if !["o", "oui", "y", "yes"].contains(&answer.trim().to_lowercase().as_str()) {
        return Ok(original_left(path, messages));
    }
    delete_original(path, messages)
}

pub fn delete_original(path: &Path, messages: &Messages) -> Result<String, String> {
    fs::remove_file(path).map_err(|error| format!("{} : {error}", path.display()))?;
    Ok(messages.original_deleted.to_owned())
}

/// Ce que contient le fichier : ce qui sert, et les noms de ce qui est retiré.
fn parse(text: &str) -> Result<(WireguardConfig, Vec<&'static str>), ConfigError> {
    let (mut in_server, mut servers) = (None, 0);
    let mut addresses: Vec<IpAddr> = Vec::new();
    let (mut private_key, mut mtu) = (None, None);
    let (mut dns, mut allowed) = (Vec::new(), Vec::new());
    let (mut server_key, mut preshared_key, mut endpoint) = (None, None, None);
    let mut removed = Vec::new();

    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            in_server = Some(false);
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            servers += 1;
            if servers > 1 {
                return Err(ConfigError::SecondServer(number));
            }
            in_server = Some(true);
            continue;
        }

        let unreadable = ConfigError::Unreadable(number);
        let (Some((option, value)), Some(in_server)) = (line.split_once('='), in_server) else {
            return Err(unreadable);
        };
        let (option, value) = (option.trim(), value.trim());
        let is = |name: &str| option.eq_ignore_ascii_case(name);
        let invalid = |name| ConfigError::InvalidValue(number, name);
        match in_server {
            false if is("PrivateKey") => {
                set(&mut private_key, SecretKey::try_from(value.to_owned()).ok())
                    .ok_or(invalid("PrivateKey"))?;
            }
            false if is("Address") => {
                for address in value.split(',') {
                    addresses.push(own_address(address.trim()).ok_or(invalid("Address"))?);
                }
            }
            false if is("MTU") => {
                let parsed = value
                    .parse()
                    .ok()
                    .and_then(|mtu: u16| Mtu::try_from(mtu).ok());
                set(&mut mtu, parsed).ok_or(invalid("MTU"))?;
            }
            true if is("PublicKey") => {
                set(&mut server_key, Key::try_from(value.to_owned()).ok())
                    .ok_or(invalid("PublicKey"))?;
            }
            true if is("PresharedKey") => {
                set(
                    &mut preshared_key,
                    SecretKey::try_from(value.to_owned()).ok(),
                )
                .ok_or(invalid("PresharedKey"))?;
            }
            true if is("Endpoint") => {
                set(&mut endpoint, Endpoint::try_from(value.to_owned()).ok())
                    .ok_or(invalid("Endpoint"))?;
            }
            // Remplacé pour les membres. Dit seulement s'il s'agit de tout Internet : une
            // plage illisible n'y change rien.
            true if is("AllowedIPs") => {
                allowed.extend(value.split(',').filter_map(|range| range_of(range.trim())));
            }
            true if is("PersistentKeepalive") => {}
            false if is("DNS") => {
                for server in value.split(',').map(str::trim) {
                    match server.parse() {
                        Ok(server) => dns.push(server),
                        Err(_) if !removed.contains(&"DNS") => removed.push("DNS"),
                        Err(_) => {}
                    }
                }
            }
            _ => {
                let mut known = HOOKS.into_iter().chain(DROPPED);
                let name = known
                    .find(|name| !in_server && is(name))
                    .ok_or(unreadable)?;
                if !removed.contains(&name) {
                    removed.push(name);
                }
            }
        }
    }

    let config = WireguardConfig {
        private_key: private_key.ok_or(ConfigError::Missing("PrivateKey"))?,
        addresses: match addresses.is_empty() {
            true => return Err(ConfigError::Missing("Address")),
            false => addresses,
        },
        mtu,
        server_key: server_key.ok_or(ConfigError::Missing("PublicKey"))?,
        preshared_key,
        endpoint: endpoint.ok_or(ConfigError::Missing("Endpoint"))?,
        dns,
        carries: Carries::of(&allowed),
    };
    Ok((config, removed))
}

/// Rien si la valeur est mauvaise, ou donnée deux fois : laquelle serait la bonne ?
fn set<T>(slot: &mut Option<T>, value: Option<T>) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(value?);
    Some(())
}

/// L'adresse sans la longueur de son préfixe : seules celles des membres passent par
/// le lien.
fn own_address(text: &str) -> Option<IpAddr> {
    let (address, length) = text.split_once('/').unwrap_or((text, "0"));
    let address: IpAddr = address.parse().ok()?;
    let max = if address.is_ipv6() { 128 } else { 32 };
    (length.parse::<u8>().ok()? <= max).then_some(address)
}

/// Une plage d'`AllowedIPs`. Sans longueur, une seule adresse.
fn range_of(text: &str) -> Option<(IpAddr, u8)> {
    let address = own_address(text)?;
    let length = match text.split_once('/') {
        Some((_, length)) => length.parse().ok()?,
        None if address.is_ipv6() => 128,
        None => 32,
    };
    Some((address, length))
}

fn summary(config: &WireguardConfig, removed: &[&'static str], messages: &Messages) -> Vec<String> {
    let mut lines = vec![
        messages.kept.to_owned(),
        format!("  PrivateKey : {}", messages.encrypted),
        format!("  Address : {}", join(&config.addresses)),
    ];
    if let Some(mtu) = config.mtu {
        lines.push(format!("  MTU : {mtu}"));
    }
    if !config.dns.is_empty() {
        let servers = join(&config.dns);
        lines.push(format!("  DNS : {servers} ({})", messages.tunnel_only));
    }
    lines.push(format!("  Endpoint : {}", config.endpoint));
    if config.preshared_key.is_some() {
        lines.push(format!("  PresharedKey : {}", messages.encrypted));
    }
    lines.push(messages.replaced.to_owned());
    let mut allowed = messages.members_only.to_owned();
    if config.carries.ipv4 {
        allowed += messages.internet_during_tunnel;
    }
    lines.push(format!("  AllowedIPs : {allowed}"));
    lines.push("  PersistentKeepalive : 25 s".to_owned());
    if !removed.is_empty() {
        lines.push(messages.dropped.to_owned());
    }
    for name in removed {
        let why = match *name {
            "DNS" => format!(" : {}", messages.dns_domains),
            name if HOOKS.contains(&name) => format!(" : {}", messages.never_run),
            _ => String::new(),
        };
        lines.push(format!("  {name}{why}"));
    }
    lines
}
