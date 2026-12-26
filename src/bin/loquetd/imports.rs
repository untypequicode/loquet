//! Les liens importés : leur clé, que systemd déchiffre pour le seul tunnel, et ce
//! tunnel, qui ne tourne que si un groupe ouvert l'utilise, ou s'il porte tout Internet.

use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fs,
    io::{self, Write as _},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use loquet::{
    protocol::ImportedLink,
    wireguard::{Carries, Endpoint, Key, LINK_PREFIX, Mtu, WireguardConfig},
};
use serde::{Deserialize, Serialize};

use crate::{
    Config, Link, Peer,
    links::{self, run},
    openings::now,
    relays::Relay,
    servers,
    store::{Store, replace_durably},
    tunnel::Options,
};

/// Le même nom que dans `nix/imports.nix`.
const CREDENTIAL: &str = "wireguard";

/// Ce que Loquet retient en clair d'un lien importé.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Imported {
    /// Les adresses de ce PC.
    addresses: Vec<IpAddr>,
    server_key: Key,
    endpoint: Endpoint,
    mtu: Option<Mtu>,
    #[serde(default)]
    has_preshared_key: bool,
    /// La clé publique de ce PC. Absente pour un lien importé avant que Loquet ne la retienne.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    own_key: Option<Key>,
    #[serde(default)]
    dns: Vec<IpAddr>,
    /// Absent pour un lien importé avant que Loquet ne le retienne.
    #[serde(default)]
    carries: Carries,
    /// Le mot de passe a été donné pour y faire passer tout Internet.
    #[serde(default)]
    pub approved: bool,
    /// Le serveur est un relais, rejoint par une invitation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay: Option<Box<Relay>>,
}

impl Imported {
    pub fn with_relay(mut self, relay: Relay) -> Self {
        self.relay = Some(Box::new(relay));
        self
    }

    pub fn relay(&self) -> Option<&Relay> {
        self.relay.as_deref()
    }

    pub fn relay_mut(&mut self) -> Option<&mut Relay> {
        self.relay.as_deref_mut()
    }

    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    pub fn set_address(&mut self, address: IpAddr) {
        self.addresses = vec![address];
    }

    pub fn with_own_key(self, own_key: Option<Key>) -> Self {
        Self { own_key, ..self }
    }

    pub fn own_key(&self) -> Option<&Key> {
        self.own_key.as_ref()
    }

    pub fn server_key(&self) -> &Key {
        &self.server_key
    }

    pub fn endpoint(&self) -> String {
        self.endpoint.to_string()
    }

    pub fn export(&self, name: &str) -> ImportedLink {
        ImportedLink {
            name: name.to_owned(),
            addresses: self.addresses.clone(),
            server_key: self.server_key.clone(),
            endpoint: self.endpoint.clone(),
            mtu: self.mtu,
            has_preshared_key: self.has_preshared_key,
            full_tunnel: self.carries.ipv4,
            dns: self.dns.clone(),
        }
    }
}

pub type ImportedLinks = BTreeMap<String, Imported>;

impl From<&WireguardConfig> for Imported {
    fn from(config: &WireguardConfig) -> Self {
        Self {
            addresses: config.addresses.clone(),
            server_key: config.server_key.clone(),
            endpoint: config.endpoint.clone(),
            mtu: config.mtu,
            has_preshared_key: config.preshared_key.is_some(),
            own_key: None,
            dns: config.dns.clone(),
            carries: config.carries,
            approved: false,
            relay: None,
        }
    }
}

impl From<&Imported> for Link {
    fn from(link: &Imported) -> Self {
        Self {
            addresses: link.addresses.clone(),
            public_key: link.server_key.to_string(),
            endpoint: Some(link.endpoint.to_string()),
            listen_port: None,
            auto_start: true,
            full_tunnel: Options {
                allow: link.carries.ipv4 && link.relay().is_none(),
                dns: link.dns.clone(),
                without_ipv6: !link.carries.ipv6,
                ..Options::default()
            },
            start_away_from: None,
            peers: link.relay().map(|relay| {
                let peers = relay.peers();
                peers
                    .map(|(key, address)| Peer {
                        public_key: key.to_string(),
                        addresses: vec![(*address).into()],
                    })
                    .collect()
            }),
            control: link.relay().map(|relay| relay.control().into()),
            is_pending: link.relay().is_some_and(Relay::is_pending),
        }
    }
}

/// Aucun lien de NixOS ne porte un tel nom.
pub fn is_imported(link: &str) -> bool {
    link.starts_with(LINK_PREFIX)
}

/// Chiffre ce que `wg` doit savoir, clés comprises, pour cette machine.
pub fn save_secrets(store_file: &Path, link: &str, config: &WireguardConfig) -> io::Result<()> {
    let mut text = format!(
        "[Interface]\nPrivateKey = {}\n[Peer]\nPublicKey = {}\nEndpoint = {}\nPersistentKeepalive = 25\n",
        config.private_key.reveal(),
        config.server_key,
        config.endpoint,
    );
    if let Some(key) = &config.preshared_key {
        text += &format!("PresharedKey = {}\n", key.reveal());
    }

    let mut encrypt = Command::new("systemd-creds")
        .args(["encrypt", "--with-key=host", "--name", CREDENTIAL, "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = encrypt.stdin.take().expect("stdin is piped");
    let written = stdin.write_all(text.as_bytes());
    drop(stdin);
    let output = encrypt.wait_with_output()?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!("systemd-creds: {}", error.trim())));
    }
    written?;
    let directory = directory(store_file);
    fs::create_dir_all(&directory)?;
    replace_durably(&directory.join(format!("{link}.cred")), &output.stdout)
}

/// Supprime les clés des liens retirés, ou dont l'import n'a pas abouti.
pub fn forget_unused_secrets(store_file: &Path, links: &ImportedLinks) {
    let forget = || -> io::Result<()> {
        for entry in fs::read_dir(directory(store_file))? {
            let path = entry?.path();
            let link = path.file_stem().and_then(|stem| stem.to_str());
            let is_used = path
                .extension()
                .is_some_and(|extension| extension == "cred")
                && link.is_some_and(|link| links.contains_key(link));
            if !is_used {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    };
    match forget() {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            eprintln!("cannot delete the unused keys: {error}");
        }
        _ => {}
    }
}

/// Le même chemin que dans `nix/imports.nix`.
fn directory(store_file: &Path) -> PathBuf {
    store_file.with_file_name("links")
}

/// Monte le tunnel, dans son propre service (`loquet-imported-link@.service`).
pub fn up(config: &Config, store_file: &Path, name: &str) -> Result<(), Box<dyn Error>> {
    let store = Store::load(store_file)?;
    let link = store.links().get(name).ok_or("unknown link")?;
    let credentials = env::var_os("CREDENTIALS_DIRECTORY").ok_or("no credentials")?;
    let secrets = Path::new(&credentials).join(CREDENTIAL);

    // Un rechargement raté de nftables garde l'ancien filtrage, qui peut ne pas
    // connaître les liens importés.
    let element = format!("{{ \"{name}\" }}");
    run(
        "nft",
        &["get", "element", "inet", "loquet", "links", &element],
    )?;

    // Avant l'interface : chercher le nom du serveur peut prendre du temps, ou échouer.
    let server = servers::address_at_start(config, &store, name)?;
    run("ip", &["link", "add", "dev", name, "type", "wireguard"])?;
    set_secrets(name, &fs::read_to_string(secrets)?)?;
    let key = link.server_key.to_string();
    run("wg", &["set", name, "peer", &key, "endpoint", &server])?;
    for address in &link.addresses {
        let address = links::host_prefix(address);
        run("ip", &["address", "add", &address, "dev", name])?;
    }
    if let Some(mtu) = link.mtu {
        run("ip", &["link", "set", "dev", name, "mtu", &mtu.to_string()])?;
    }
    links::start(config, &store, name, link.into())?;
    Ok(())
}

/// Tout sauf l'adresse du serveur, que `wg` chercherait lui-même.
fn set_secrets(link: &str, secrets: &str) -> io::Result<()> {
    let kept = secrets.lines().filter(|line| !line.starts_with("Endpoint"));
    let kept: String = kept.map(|line| format!("{line}\n")).collect();
    let mut wg = Command::new("wg")
        .args(["setconf", link, "/dev/stdin"])
        .stdin(Stdio::piped())
        .spawn()?;
    let mut stdin = wg.stdin.take().expect("stdin is piped");
    let written = stdin.write_all(kept.as_bytes());
    drop(stdin);
    if !wg.wait()?.success() {
        return Err(io::Error::other("wg setconf failed"));
    }
    written
}

/// Démarre les tunnels qui servent, arrête les autres, et revient à `until`, quand la
/// prochaine ouverture expire : le noyau ferme l'accès seul, mais pas le tunnel.
pub fn follow(used: &[&str], unused: &[&str], until: Option<Duration>) -> io::Result<()> {
    if !unused.is_empty() {
        systemctl("stop", unused)?;
    }
    // Démarrer un tunnel déjà là ne fait rien, mais annule un arrêt en cours.
    if !used.is_empty() && !links::is_firewall_stopping()? {
        systemctl("start", used)?;
    }

    // Il n'existe pas toujours.
    _ = run("systemctl", &["stop", "loquet-expiry.timer"]);
    let Some(until) = until else {
        return Ok(());
    };
    // Une heure déjà passée ne déclencherait jamais rien.
    let left = until.saturating_sub(now()) + Duration::from_secs(2);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_add(left);
    let calendar = format!("--on-calendar=@{}", time.as_secs());
    run(
        "systemd-run",
        &[
            "--quiet",
            "--unit=loquet-expiry",
            "--timer-property=AccuracySec=1s",
            &calendar,
        ],
    )?;
    Ok(())
}

pub fn start(links: &[&str]) -> io::Result<()> {
    if links::is_firewall_stopping()? {
        return Ok(());
    }
    systemctl("start", links)
}

pub fn restart(link: &str) -> io::Result<()> {
    systemctl("restart", &[link])
}

/// Sans attendre : le serveur d'un lien peut être injoignable.
fn systemctl(verb: &str, links: &[&str]) -> io::Result<()> {
    let units = links.iter().map(|link| links::unit(link));
    let arguments: Vec<String> = [verb.to_owned(), "--no-block".to_owned()]
        .into_iter()
        .chain(units)
        .collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    run("systemctl", &arguments).map(drop)
}
