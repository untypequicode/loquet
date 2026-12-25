//! Le suivi du tunnel complet, tant qu'il est demandé : le DNS, et ce que devient le
//! serveur. Il ne bloque rien et n'ouvre rien : c'est à loquetd de le faire. S'il
//! s'arrête, ce qui était bloqué le reste.
//!
//! WireGuard ne dit pas que son serveur est tombé. Mais un serveur en marche répond en
//! dix secondes à toute donnée, au pire par un paquet vide.

use std::{
    env,
    error::Error,
    fs,
    io::{self, ErrorKind, Write as _},
    net::IpAddr,
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use loquet::protocol::OnFailure;
use serde::Deserialize;

use crate::{
    filter::{RUNTIME_DIR, replace_file},
    links::run,
    read_config, refresh,
    store::Store,
    tunnel::{Tunnel, health_file},
};

const PAUSE: Duration = Duration::from_secs(5);

/// Tant que le serveur n'a pas répondu, la personne attend peut-être.
const SHORT_PAUSE: Duration = Duration::from_secs(1);

/// Plus que ce qu'envoie un lien sans trafic entre deux réponses de son serveur : cinq
/// maintiens de connexion et une demande de nouvelle clé.
const UNANSWERED_BYTES: u64 = 600;

/// Une clé plus vieille ne sert plus : le serveur n'a pas renouvelé la dernière.
const STALE_KEY: u64 = 180;

/// Combien de temps le doute doit durer. L'horloge s'arrête pendant la veille : au réveil,
/// le serveur a encore ce temps pour répondre.
const PATIENCE: Duration = Duration::from_secs(20);

/// Le nom de notre entrée pour `resolvconf`.
const RESOLVCONF_NAME: &str = "loquet";

/// Le programme qui tient le DNS de ce PC.
#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsManager {
    Resolved,
    Resolvconf,
}

#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    Up,
    Down,
}

struct Health {
    link: String,
    server_key: String,
    verdict: Option<Verdict>,
    /// L'interface suivie. Elle change si le lien redémarre.
    index: Option<u32>,
    received: u64,
    /// Ce qui avait été envoyé à la dernière réponse.
    sent: u64,
    doubted_since: Option<Instant>,
}

struct Sample {
    received: u64,
    sent: u64,
    is_stale: bool,
}

impl Health {
    fn new(link: &str, server_key: String) -> Self {
        Self {
            link: link.to_owned(),
            server_key,
            verdict: None,
            index: None,
            received: 0,
            sent: 0,
            doubted_since: None,
        }
    }

    fn sample(&self) -> io::Result<Sample> {
        // Une question à la fois : `wg show … dump` donnerait aussi la clé privée.
        let ask = |what| -> io::Result<Vec<u64>> {
            let shown = run("wg", &["show", &self.link, what])?;
            let shown = String::from_utf8_lossy(&shown.stdout);
            let mut peers = shown.lines().map(|line| line.split('\t'));
            let server =
                peers.find_map(|mut peer| (peer.next()? == self.server_key).then_some(peer));
            let numbers = server.into_iter().flatten().map(str::parse);
            numbers
                .collect::<Result<_, _>>()
                .map_err(|_| ErrorKind::InvalidData.into())
        };
        let (transfer, handshake) = (ask("transfer")?, ask("latest-handshakes")?);
        let (&[received, sent], &[handshake]) = (&transfer[..], &handshake[..]) else {
            return Err(ErrorKind::InvalidData.into());
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.unwrap_or_default().as_secs();
        Ok(Sample {
            received,
            sent,
            is_stale: now.saturating_sub(handshake) > STALE_KEY,
        })
    }

    fn look(&mut self) -> Option<Verdict> {
        let index = interface_index(&self.link);
        let sample = index.and_then(|_| self.sample().ok());
        let Some(sample) = sample else {
            self.index = None;
            return Some(Verdict::Down);
        };
        let is_new = index != self.index;
        // Avec une vieille clé, ce qui arrive n'est pas une réponse : le serveur nous
        // cherche, sans nous entendre.
        if is_new || (sample.received != self.received && !sample.is_stale) {
            self.index = index;
            self.received = sample.received;
            self.sent = sample.sent;
            self.doubted_since = None;
            // Sur un lien qui vient d'apparaître, rien ne dit encore que le serveur répond.
            return (!sample.is_stale).then_some(Verdict::Up);
        }
        if sample.is_stale || sample.sent.saturating_sub(self.sent) > UNANSWERED_BYTES {
            let since = *self.doubted_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= PATIENCE {
                return Some(Verdict::Down);
            }
        } else {
            self.doubted_since = None;
        }
        self.verdict
    }

    /// Vrai si loquetd doit en tenir compte.
    fn update(&mut self) -> io::Result<bool> {
        let verdict = self.look();
        if verdict == self.verdict {
            return Ok(false);
        }
        self.verdict = verdict;
        match verdict {
            Some(Verdict::Up) => replace_file(&health_file(), b"up")?,
            Some(Verdict::Down) => replace_file(&health_file(), b"down")?,
            None => fs::remove_file(health_file()).or_else(ignore_missing)?,
        }
        Ok(true)
    }
}

struct Dns {
    manager: Option<DnsManager>,
    link: String,
    servers: Vec<IpAddr>,
    /// L'interface à laquelle il est réglé : systemd-resolved l'oublie avec elle.
    set_on: Option<u32>,
    /// L'interface de Tailscale, qui répond elle-même pour ses domaines.
    tailscale: Option<String>,
    /// Les domaines réglés pour le tunnel.
    domains: Vec<String>,
}

/// Bien plus qu'un réseau n'en annonce.
const MAX_DOMAINS: usize = 32;

/// Ce que dit `resolvectl domain` : les domaines réglés pour `link`, et ceux qu'il devrait
/// avoir. systemd-resolved préfère le domaine le plus précis : sans ceux des autres réseaux,
/// une question pour eux n'irait qu'à leur serveur, qui est bloqué.
fn domains(shown: &str, link: &str, tailscale: Option<&str>) -> (Vec<String>, Vec<String>) {
    let mut current = Vec::new();
    // Toutes les questions, même celles qu'un autre réseau voudrait.
    let mut wanted = vec!["~.".to_owned()];
    for line in shown.lines() {
        // `Link 3 (eth1): corp.example ~lan`
        let Some((interface, list)) = line
            .strip_prefix("Link ")
            .and_then(|line| line.split_once(" ("))
            .and_then(|(_, line)| line.split_once("):"))
        else {
            continue;
        };
        if interface == link {
            current = list.split_whitespace().map(str::to_owned).collect();
        } else if Some(interface) != tailscale {
            for domain in list.split_whitespace() {
                let domain = format!("~{}", domain.trim_start_matches('~'));
                if wanted.len() < MAX_DOMAINS && !wanted.contains(&domain) {
                    wanted.push(domain);
                }
            }
        }
    }
    (current, wanted)
}

impl Dns {
    fn set(&mut self) -> io::Result<()> {
        let index = interface_index(&self.link);
        let Some(manager) = self.manager.filter(|_| !self.servers.is_empty()) else {
            return Ok(());
        };
        if index.is_none() {
            return Ok(());
        }
        if index == self.set_on {
            return match manager {
                DnsManager::Resolved => self.follow_domains(),
                DnsManager::Resolvconf => Ok(()),
            };
        }
        // Avant : il faut pouvoir le défaire même après une panne au milieu.
        replace_file(&dns_file(), self.link.as_bytes())?;
        let servers: Vec<String> = self.servers.iter().map(ToString::to_string).collect();
        match manager {
            DnsManager::Resolved => {
                let servers = servers.iter().map(String::as_str);
                let arguments: Vec<&str> = ["dns", &self.link].into_iter().chain(servers).collect();
                run("resolvectl", &arguments)?;
                // Le tunnel le chiffre déjà, et le serveur d'une box ne sait pas le faire.
                run("resolvectl", &["dnsovertls", &self.link, "no"])?;
                // Avant ceux des autres réseaux, que systemd-resolved pourrait refuser.
                run("resolvectl", &["domain", &self.link, "~."])?;
                run("resolvectl", &["flush-caches"])?;
                self.domains = vec!["~.".to_owned()];
                log(self.follow_domains());
            }
            DnsManager::Resolvconf => {
                let lines = servers
                    .iter()
                    .map(|server| format!("nameserver {server}\n"));
                let lines: String = lines.collect();
                let arguments = ["-a", RESOLVCONF_NAME, "-m", "0", "-x"];
                resolvconf(&arguments, lines.as_bytes())?;
            }
        }
        self.set_on = index;
        Ok(())
    }

    /// Un autre réseau est arrivé, ou systemd-resolved a tout oublié.
    fn follow_domains(&mut self) -> io::Result<()> {
        let shown = run("resolvectl", &["domain"])?;
        let shown = String::from_utf8_lossy(&shown.stdout);
        let (current, wanted) = domains(&shown, &self.link, self.tailscale.as_deref());
        if !current.iter().any(|domain| domain == "~.") {
            self.set_on = None;
            self.domains.clear();
            return Ok(());
        }
        if wanted != self.domains {
            // Une fois : un domaine refusé ne sera pas mieux accepté plus tard.
            self.domains.clone_from(&wanted);
            let arguments = ["domain", &self.link].into_iter();
            let wanted = wanted.iter().map(String::as_str);
            let arguments: Vec<&str> = arguments.chain(wanted).collect();
            run("resolvectl", &arguments)?;
        }
        Ok(())
    }

    fn unset(&mut self) -> io::Result<()> {
        self.set_on = None;
        self.domains.clear();
        match self.manager {
            Some(manager) => restore(manager),
            None => Ok(()),
        }
    }
}

/// Le lien dont le DNS est réglé.
fn dns_file() -> PathBuf {
    Path::new(RUNTIME_DIR).join("tunnel-dns")
}

/// Rend son DNS à ce PC, même si le suivi a été tué.
fn restore(manager: DnsManager) -> io::Result<()> {
    let link = match fs::read_to_string(dns_file()) {
        Ok(link) => link,
        Err(error) => return ignore_missing(error),
    };
    match manager {
        DnsManager::Resolved => {
            if interface_index(&link).is_some() {
                run("resolvectl", &["revert", &link])?;
            }
            run("resolvectl", &["flush-caches"])?;
        }
        DnsManager::Resolvconf => resolvconf(&["-f", "-d", RESOLVCONF_NAME], b"")?,
    }
    fs::remove_file(dns_file())
}

pub fn restore_dns(config_file: &Path) -> Result<(), Box<dyn Error>> {
    if let Some(manager) = read_config(config_file)?.dns_manager {
        restore(manager)?;
    }
    Ok(())
}

fn resolvconf(arguments: &[&str], input: &[u8]) -> io::Result<()> {
    let mut program = Command::new("resolvconf")
        .args(arguments)
        .stdin(Stdio::piped())
        .spawn()?;
    let mut stdin = program.stdin.take().expect("stdin is piped");
    let written = stdin.write_all(input);
    drop(stdin);
    if !program.wait()?.success() {
        return Err(io::Error::other("resolvconf failed"));
    }
    match written {
        // Il n'attend rien pour retirer.
        Err(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
        written => written,
    }
}

fn ignore_missing(error: io::Error) -> io::Result<()> {
    match error.kind() {
        ErrorKind::NotFound => Ok(()),
        _ => Err(error),
    }
}

fn interface_index(link: &str) -> Option<u32> {
    let index = fs::read_to_string(format!("/sys/class/net/{link}/ifindex"));
    index.ok()?.trim().parse().ok()
}

fn log(result: io::Result<()>) {
    if let Err(error) = result {
        eprintln!("cannot change the DNS: {error}");
    }
}

pub fn watch(config_file: &Path, store_file: &Path) -> Result<(), Box<dyn Error>> {
    let Some(tunnel) = Tunnel::load()? else {
        return Ok(());
    };
    let config = read_config(config_file)?;
    let dns_manager = config.dns_manager;
    let tailscale = config.tailscale.clone();
    let config = config.with_imported(&Store::load(store_file)?);
    // Sans le lien, loquetd bloque tout : il n'y a rien à suivre.
    let link = config.links.get(&tunnel.link);
    let server_key = link.map(|link| link.public_key.clone()).unwrap_or_default();
    let options = link.map(|link| &link.full_tunnel);
    let mut dns = Dns {
        manager: dns_manager,
        link: tunnel.link.clone(),
        servers: options
            .map(|options| options.dns.clone())
            .unwrap_or_default(),
        set_on: None,
        tailscale,
        domains: Vec::new(),
    };
    let falls_back = options.is_some_and(|options| options.on_failure == OnFailure::Direct);
    let mut health = Health::new(&tunnel.link, server_key);
    let mut is_ready = false;
    loop {
        let has_changed = health.update()?;
        let is_beside = falls_back && health.verdict == Some(Verdict::Down);
        // Une question pour le DNS du tunnel ne doit jamais partir à côté : on le retire
        // avant d'ouvrir le chemin direct, et on le remet après l'avoir fermé.
        if is_beside {
            log(dns.unset());
        }
        if !is_ready {
            // loquetd attend que le DNS soit réglé : lui parler maintenant le bloquerait.
            if !is_beside {
                log(dns.set());
            }
            tell_ready()?;
            is_ready = true;
        }
        if has_changed && let Err(error) = refresh() {
            eprintln!("cannot tell loquetd: {error}");
        }
        if !is_beside {
            log(dns.set());
        }
        thread::sleep(match health.verdict {
            None => SHORT_PAUSE,
            Some(_) => PAUSE,
        });
    }
}

/// Voir `sd_notify(3)`.
pub fn tell_ready() -> io::Result<()> {
    let Some(socket) = env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    UnixDatagram::unbound()?.send_to(b"READY=1", socket)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_of_other_networks() {
        let shown = "Global: maison.example\n\
                     Link 2 (eth0): corp.example ~lan\n\
                     Link 3 (tailscale0): tailnet.example ~100.in-addr.arpa\n\
                     Link 4 (docker0):\n\
                     Link 5 (wg-maison): ~.\n\
                     Link 6 (wlan0): ~. corp.example\n";
        let (current, wanted) = domains(shown, "wg-maison", Some("tailscale0"));
        assert_eq!(current, ["~."]);
        assert_eq!(wanted, ["~.", "~corp.example", "~lan"]);
    }
}
