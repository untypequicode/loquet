//! L'adresse des serveurs et des relais donnés par leur nom. Un nom en a souvent plusieurs, en
//! IPv4 et en IPv6 : la bonne est celle que ce PC peut joindre maintenant. Voir l'ADR 11.
//!
//! Un petit service (`loquet-servers`) la cherche après un changement de réseau, un réveil ou
//! `loquet vpn`, puis s'arrête. Ce n'est jamais loquetd qui cherche un nom : un DNS muet ne
//! doit retarder ni une ouverture, ni une coupure. Et ce n'est jamais root qui lit la réponse
//! du DNS, mais un programme sans droits (`loquet-resolver`).

use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    io::{self, BufRead as _, BufReader, ErrorKind, Read as _, Write as _},
    net::{IpAddr, Shutdown, SocketAddr, ToSocketAddrs as _},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use loquet::protocol::{Connection, Request, Response, SOCKET_PATH};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    Config, Link, REFRESH_TIMEOUT,
    filter::{RUNTIME_DIR, replace_file},
    links::{call_server, is_running, run},
    network::{Network, endpoint_address},
    read_config,
    store::Store,
    tunnel::{self, Tunnel},
};

/// Le même chemin que dans `nix/servers.nix`.
const RESOLVER: &str = "/run/loquet-resolver.sock";

const SERVICE: &str = "loquet-servers.service";
const TIMER: &str = "loquet-servers.timer";

/// Un DNS muet : le service peut attendre, il est seul.
const RESOLVES_WITHIN: Duration = Duration::from_secs(12);

/// Bien plus qu'un serveur n'en a.
const MAX_ADDRESSES: usize = 16;

/// Le nom le plus long, plus une fin de ligne.
const MAX_NAME: u64 = 256;

/// Même sans trafic, le maintien de connexion renouvelle la clé avant ce délai. Au-delà, le
/// serveur ne répond plus.
const STALE_KEY: Duration = Duration::from_secs(240);

/// Plus que ce qu'envoie un lien sans trafic entre deux réponses.
const UNANSWERED_BYTES: u64 = 600;

/// Sans trafic, le temps d'attendre un signe du serveur.
const ANSWERS_WITHIN: Duration = Duration::from_secs(16);

/// Le temps qu'une nouvelle adresse fasse ses preuves. Le noyau ne réessaie une poignée de
/// main que toutes les 5 s.
const PROVES_WITHIN: Duration = Duration::from_secs(11);

/// Après un changement, le temps que le réseau et le DNS reviennent.
const NETWORK_WITHIN: Duration = Duration::from_secs(40);

/// Entre deux recherches pour un serveur qui ne répond nulle part.
const FIRST_WAIT: Duration = Duration::from_secs(4 * 60);
const LONGEST_WAIT: Duration = Duration::from_secs(60 * 60);

/// Ce que le service retient d'un passage à l'autre.
#[derive(Default, Serialize, Deserialize)]
struct Memory {
    /// Les adresses de chaque nom, pour ne pas attendre le DNS quand le réseau change.
    known: BTreeMap<String, Vec<IpAddr>>,
    links: BTreeMap<String, Seen>,
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct Seen {
    received: u64,
    sent: u64,
    /// Après des recherches sans résultat : quand recommencer, sur [`uptime`].
    next_try: Duration,
    wait: Duration,
}

/// Ce que dit `wg` d'un lien, tous ses pairs ensemble.
struct Sample {
    server: Option<SocketAddr>,
    /// Un appareil d'un relais n'est pas à la même adresse que lui.
    is_split: bool,
    /// L'âge de la dernière poignée de main avec le serveur.
    age: Option<Duration>,
    received: u64,
    sent: u64,
}

/// Où en est la recherche pour un lien.
struct Search {
    since: Instant,
    received: u64,
    sent: u64,
    /// Depuis quand ce qui est envoyé reste sans réponse.
    doubted_since: Option<Instant>,
    tried: Vec<IpAddr>,
    /// Le DNS a été interrogé pendant ce passage : [`Memory::known`] est à jour.
    is_resolved: bool,
    has_moved: bool,
}

enum Step {
    /// Rien de plus à faire pour ce lien.
    Done,
    /// Aucune adresse ne marche.
    Lost,
    Wait,
    /// Il faut demander au DNS les adresses de ce nom.
    Ask(String),
}

fn memory_file() -> PathBuf {
    Path::new(RUNTIME_DIR).join("server-addresses.json")
}

fn network_file() -> PathBuf {
    Path::new(RUNTIME_DIR).join("server-network.json")
}

/// Quelque chose a changé. Sans ce fichier, c'est la minuterie qui lance le service, pour
/// vérifier. Le même chemin que dans `nix/servers.nix`.
fn changed_file() -> PathBuf {
    Path::new(RUNTIME_DIR).join("servers-changed")
}

fn load<T: DeserializeOwned + Default>(path: &Path) -> T {
    let content = fs::read(path).and_then(|content| Ok(serde_json::from_slice(&content)?));
    content.unwrap_or_else(|error: io::Error| {
        if error.kind() != ErrorKind::NotFound {
            eprintln!("{}: {error}", path.display());
        }
        T::default()
    })
}

/// Le temps depuis le démarrage, veille comprise.
fn uptime() -> Duration {
    crate::openings::now()
}

/// Le nom du serveur, et son port. Rien s'il est donné par son adresse.
pub fn name_of(link: &Link) -> Option<(&str, u16)> {
    let endpoint = link.endpoint.as_deref()?;
    if endpoint_address(endpoint).is_some() {
        return None;
    }
    let (host, port) = endpoint.rsplit_once(':')?;
    Some((host, port.parse().ok()?))
}

/// Une adresse qui peut être celle d'un serveur.
fn is_plausible(address: &IpAddr) -> bool {
    !(address.is_unspecified() || address.is_loopback() || address.is_multicast())
}

/// `loquet-resolver` : lit un nom, écrit ses adresses. Lui seul lit ce qu'envoie le DNS.
pub fn answer_name() -> Result<(), Box<dyn Error>> {
    let mut name = String::new();
    io::stdin().lock().take(MAX_NAME).read_line(&mut name)?;
    let mut output = io::stdout().lock();
    let mut known = Vec::new();
    for address in (name.trim(), 0).to_socket_addrs()? {
        let address = address.ip().to_canonical();
        if is_plausible(&address) && !known.contains(&address) && known.len() < MAX_ADDRESSES {
            writeln!(output, "{address}")?;
            known.push(address);
        }
    }
    Ok(())
}

/// Les adresses de ce nom, dans l'ordre que préfère ce PC.
fn resolve(name: &str) -> io::Result<Vec<IpAddr>> {
    let start = Instant::now();
    let mut resolver = UnixStream::connect(RESOLVER)?;
    resolver.set_write_timeout(Some(RESOLVES_WITHIN))?;
    writeln!(resolver, "{name}")?;
    resolver.shutdown(Shutdown::Write)?;
    let mut lines = BufReader::new(resolver.try_clone()?.take(4096));
    let mut addresses = Vec::new();
    loop {
        let left = RESOLVES_WITHIN.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        resolver.set_read_timeout(Some(left))?;
        let mut line = String::new();
        if lines.read_line(&mut line)? == 0 {
            break;
        }
        let address = line.trim().parse();
        let address: IpAddr = address.map_err(|_| io::Error::from(ErrorKind::InvalidData))?;
        if is_plausible(&address) && addresses.len() < MAX_ADDRESSES {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        return Err(io::Error::other(format!("{name}: no address found")));
    }
    Ok(addresses)
}

/// Vrai si un paquet pour cette adresse peut partir maintenant. Le noyau dit par où, et le
/// blocage du tunnel complet refuse ce qui passerait à côté.
fn is_reachable(path: &Paths, address: &IpAddr) -> bool {
    #[derive(Deserialize)]
    struct Shown {
        dev: Option<String>,
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    let family = if address.is_ipv6() { "-6" } else { "-4" };
    let address_text = address.to_string();
    let mut arguments = vec![family, "-json", "route", "get", &address_text];
    if path.is_marked {
        arguments.extend(["mark", tunnel::MARK]);
    }
    // Il échoue si aucune route n'y mène, ou si l'une d'elles la refuse.
    let Ok(shown) = Command::new("ip").args(&arguments).output() else {
        return false;
    };
    let shown: Vec<Shown> = serde_json::from_slice(&shown.stdout).unwrap_or_default();
    let mut routes = shown.into_iter().filter(|route| route.kind.is_none());
    let Some(interface) = routes.find_map(|route| route.dev) else {
        return false;
    };
    // Un lien ne peut pas passer dans lui-même.
    interface != path.link
        && (path.is_marked
            || !path.is_blocked
            || path.inside.contains(&interface)
            || tunnel::is_local(address))
}

/// Par où peut passer le trafic chiffré d'un lien.
struct Paths {
    link: String,
    /// Il passe à côté du tunnel complet.
    is_marked: bool,
    /// Le tunnel complet bloque ce qui n'y passe pas.
    is_blocked: bool,
    /// Les interfaces que ce blocage laisse passer.
    inside: Vec<String>,
}

impl Paths {
    fn new(config: &Config, network: &Network, tunnel: Option<&Tunnel>, link: &str) -> Self {
        let is_marked = tunnel.is_some_and(|tunnel| {
            let marked = tunnel::marked(config, network, &tunnel.link);
            marked.contains(link)
        });
        let interfaces = config.links.keys().chain(&config.tailscale);
        Self {
            link: link.to_owned(),
            is_marked,
            is_blocked: tunnel::is_blocking().unwrap_or(true),
            inside: interfaces.cloned().collect(),
        }
    }
}

/// `serveur:port` au démarrage d'un lien, avec une adresse que ce PC peut joindre.
pub fn print_address(
    config_file: &Path,
    store_file: &Path,
    link: &str,
) -> Result<(), Box<dyn Error>> {
    let config = read_config(config_file)?;
    println!(
        "{}",
        address_at_start(&config, &Store::load_or_empty(store_file), link)?
    );
    Ok(())
}

/// Un nom dont aucune adresse n'est joignable garde la première : le réseau vient peut-être
/// d'arriver, et `loquet-servers` suivra.
pub fn address_at_start(config: &Config, store: &Store, name: &str) -> io::Result<String> {
    let network = Network::read(config, store);
    let config = config.clone().with_imported(store);
    let link = config.links.get(name);
    let link = link.ok_or_else(|| io::Error::other("unknown link"))?;
    let endpoint = link.endpoint.as_deref();
    let endpoint = endpoint.ok_or_else(|| io::Error::other("no server to reach"))?;
    let Some((host, port)) = name_of(link) else {
        return Ok(endpoint.to_owned());
    };
    let addresses = resolve(host)?;
    let tunnel = Tunnel::load().unwrap_or(None);
    let paths = Paths::new(&config, &network, tunnel.as_ref(), name);
    let reachable = addresses
        .iter()
        .find(|address| is_reachable(&paths, address));
    let address = reachable.unwrap_or(&addresses[0]);
    Ok(SocketAddr::new(*address, port).to_string())
}

/// Les liens à suivre : en marche, avec un serveur donné par son nom. Pas ceux dont dépend le
/// tunnel complet : leur adresse est gardée tant qu'il dure (ADR 10).
fn followed<'a>(
    config: &'a Config,
    network: &Network,
    tunnel: Option<&Tunnel>,
) -> Vec<(&'a String, &'a Link)> {
    let kept = tunnel.map(|tunnel| tunnel::marked(config, network, &tunnel.link));
    let links = config.links.iter();
    links
        .filter(|(name, link)| {
            name_of(link).is_some()
                && is_running(name)
                && !kept.as_ref().is_some_and(|kept| kept.contains(*name))
        })
        .collect()
}

/// Cherche de nouveau les adresses, sans attendre. Une recherche en cours recommence : elle a
/// commencé avant ce changement.
pub fn look_again(config: &Config) {
    if !config.links.values().any(|link| name_of(link).is_some()) {
        return;
    }
    let restarted = replace_file(&changed_file(), b"")
        .and_then(|()| run("systemctl", &["restart", "--no-block", SERVICE]));
    if let Err(error) = restarted {
        eprintln!("cannot check the servers: {error}");
    }
}

/// Après un message du noyau. Seulement si ce PC n'est plus branché de la même façon :
/// `loquetd` change aussi des routes.
pub fn follow_network(config: &Config, network: &Network) -> io::Result<()> {
    let now = serde_json::to_vec(&network.surroundings())?;
    if fs::read(network_file()).is_ok_and(|before| before == now) {
        return Ok(());
    }
    look_again(config);
    replace_file(&network_file(), &now)
}

impl Sample {
    fn read(name: &str, link: &Link) -> io::Result<Self> {
        // Une question à la fois : `wg show … dump` donnerait aussi la clé privée.
        let ask = |what| -> io::Result<Vec<Vec<String>>> {
            let shown = run("wg", &["show", name, what])?;
            let shown = String::from_utf8_lossy(&shown.stdout);
            let lines = shown.lines();
            Ok(lines
                .map(|line| line.split('\t').map(str::to_owned).collect())
                .collect())
        };
        let of = |peers: &[Vec<String>], index: usize| -> Option<String> {
            let mut peers = peers.iter();
            let server = peers.find(|peer| peer.first() == Some(&link.public_key))?;
            server.get(index).cloned()
        };
        let sum = |peers: &[Vec<String>], index: usize| -> u64 {
            let numbers = peers
                .iter()
                .filter_map(|peer| peer.get(index)?.parse().ok());
            numbers.fold(0, u64::saturating_add)
        };
        let endpoints = ask("endpoints")?;
        let handshake = of(&ask("latest-handshakes")?, 1).and_then(|time| time.parse().ok());
        let transfer = ask("transfer")?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.unwrap_or_default().as_secs();
        let server = of(&endpoints, 1);
        Ok(Self {
            is_split: link.peers.is_some()
                && endpoints.iter().any(|peer| peer.get(1) != server.as_ref()),
            server: server.as_deref().and_then(endpoint_address),
            age: handshake
                .filter(|time| *time > 0)
                .map(|time| Duration::from_secs(now.saturating_sub(time))),
            received: sum(&transfer, 1),
            sent: sum(&transfer, 2),
        })
    }

    fn is_stale(&self) -> bool {
        self.age.is_none_or(|age| age > STALE_KEY)
    }
}

/// C'est loquetd qui change l'adresse : les règles d'un tunnel complet doivent la connaître
/// avant le premier paquet.
fn use_address(link: &str, address: IpAddr) -> io::Result<()> {
    let mut service = Connection::new(UnixStream::connect(SOCKET_PATH)?, REFRESH_TIMEOUT);
    let link = link.to_owned();
    service.send(&Request::UseServer { link, address })?;
    match service.receive()? {
        Response::Changed { .. } => Ok(()),
        other => Err(io::Error::other(format!("{other:?}"))),
    }
}

impl Search {
    fn new(sample: &Sample) -> Self {
        Self {
            since: Instant::now(),
            received: sample.received,
            sent: sample.sent,
            doubted_since: None,
            tried: Vec::new(),
            is_resolved: false,
            has_moved: false,
        }
    }

    /// `is_check` : rien n'a changé, on vérifie seulement que le serveur répond encore.
    fn step(
        &mut self,
        name: &str,
        link: &Link,
        paths: &Paths,
        memory: &Memory,
        is_check: bool,
    ) -> io::Result<Step> {
        let sample = Sample::read(name, link)?;
        let current = sample.server.map(|server| server.ip());
        let is_usable = current.is_some_and(|address| is_reachable(paths, &address));
        let has_answered = sample.received > self.received;
        if is_usable {
            if sample.is_split
                && let Some(address) = current
            {
                use_address(name, address)?;
            }
            // Une réponse par cette adresse, même apprise du serveur lui-même.
            if has_answered && !sample.is_stale() {
                return Ok(Step::Done);
            }
            // Une réponse vient en 10 s à toute donnée, au pire par un paquet vide.
            if !has_answered && sample.sent.saturating_sub(self.sent) > UNANSWERED_BYTES {
                self.doubted_since.get_or_insert_with(Instant::now);
            }
            let is_unanswered = self
                .doubted_since
                .is_some_and(|since| since.elapsed() >= PROVES_WITHIN);
            let is_lost = sample.is_stale() && self.since.elapsed() >= PROVES_WITHIN;
            if !is_unanswered && !is_lost {
                // Sans trafic, rien ne dira mieux que cette adresse marche.
                let is_quiet = self.since.elapsed() >= ANSWERS_WITHIN || is_check;
                return Ok(match is_quiet && !sample.is_stale() {
                    true => Step::Done,
                    false => Step::Wait,
                });
            }
            self.tried.extend(current);
        }

        let Some((host, _)) = name_of(link) else {
            return Ok(Step::Done);
        };
        // Une adresse qui ne répond plus : le nom mène peut-être ailleurs. Sinon, seul le
        // réseau a changé, et celles d'avant valent encore.
        let known = memory.known.get(host);
        let known = known.filter(|_| !is_usable || self.is_resolved);
        let Some(address) = self.next(paths, known, current) else {
            return Ok(match self.is_resolved {
                false => Step::Ask(host.to_owned()),
                true if self.tried.is_empty() => Step::Wait,
                true => Step::Lost,
            });
        };
        eprintln!("{name}: server now at {address}");
        use_address(name, address)?;
        self.tried.push(address);
        self.has_moved = true;
        self.since = Instant::now();
        self.doubted_since = None;
        (self.received, self.sent) = (sample.received, sample.sent);
        Ok(Step::Wait)
    }

    /// La première adresse joignable qui n'a pas encore été essayée.
    fn next(
        &self,
        paths: &Paths,
        known: Option<&Vec<IpAddr>>,
        current: Option<IpAddr>,
    ) -> Option<IpAddr> {
        let mut known = known.into_iter().flatten();
        let next = known.find(|address| {
            !self.tried.contains(address)
                && Some(**address) != current
                && is_reachable(paths, address)
        });
        next.copied()
    }
}

/// Le service. Lancé par un changement, ou par sa minuterie pour vérifier.
pub fn follow(config_file: &Path, store_file: &Path) -> Result<(), Box<dyn Error>> {
    let is_check = fs::remove_file(changed_file()).is_err();
    let start = Instant::now();
    let mut memory: Memory = load(&memory_file());
    let mut searches: BTreeMap<String, Search> = BTreeMap::new();
    let mut finished: Vec<String> = Vec::new();
    loop {
        // À chaque tour : le tunnel ou un lien a pu changer entre-temps.
        let declared = read_config(config_file)?;
        let store = Store::load(store_file)?;
        let network = Network::read(&declared, &store);
        let config = declared.with_imported(&store);
        let tunnel = Tunnel::load()?;
        let links = followed(&config, &network, tunnel.as_ref());
        if links.is_empty() && tunnel.is_none() {
            // Plus aucun lien à vérifier : le prochain qui démarre relancera la minuterie.
            run("systemctl", &["stop", "--no-block", TIMER])?;
            return Ok(());
        }
        memory
            .links
            .retain(|name, _| links.iter().any(|(known, _)| *known == name));

        let mut is_waiting = false;
        let mut asked: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, link) in links {
            if finished.contains(name) {
                continue;
            }
            let Ok(sample) = Sample::read(name, link) else {
                continue;
            };
            let paths = Paths::new(&config, &network, tunnel.as_ref(), name);
            if is_check && !searches.contains_key(name) {
                let seen = memory.links.entry(name.clone()).or_default();
                let is_silent = sample.received == seen.received
                    && sample.sent.saturating_sub(seen.sent) > UNANSWERED_BYTES;
                (seen.received, seen.sent) = (sample.received, sample.sent);
                let is_healthy = !sample.is_stale()
                    && !is_silent
                    && !sample.is_split
                    && sample
                        .server
                        .is_some_and(|server| is_reachable(&paths, &server.ip()));
                if is_healthy {
                    (seen.next_try, seen.wait) = (Duration::ZERO, Duration::ZERO);
                }
                if is_healthy || uptime() < seen.next_try {
                    finished.push(name.clone());
                    continue;
                }
            }
            if !is_check
                && !searches.contains_key(name)
                && let Err(error) = call_server(name, &link.public_key)
            {
                eprintln!("{name}: {error}");
            }
            let search = searches
                .entry(name.clone())
                .or_insert_with(|| Search::new(&sample));
            let step = search.step(name, link, &paths, &memory, is_check);
            let step = step.unwrap_or_else(|error| {
                eprintln!("{name}: {error}");
                Step::Wait
            });
            let step = match step {
                Step::Wait | Step::Ask(_)
                    if start.elapsed() > NETWORK_WITHIN && !search.has_moved =>
                {
                    Step::Lost
                }
                step => step,
            };
            let seen = memory.links.entry(name.clone()).or_default();
            match step {
                Step::Wait => is_waiting = true,
                Step::Ask(host) => {
                    is_waiting = true;
                    asked.entry(host).or_default().push(name.clone());
                }
                Step::Done => {
                    (seen.next_try, seen.wait) = (Duration::ZERO, Duration::ZERO);
                    finished.push(name.clone());
                }
                // Un serveur éteint ne doit pas faire chercher sans fin.
                Step::Lost => {
                    seen.wait = (seen.wait * 2).clamp(FIRST_WAIT, LONGEST_WAIT);
                    seen.next_try = uptime() + seen.wait;
                    finished.push(name.clone());
                }
            }
            if let Ok(sample) = Sample::read(name, link) {
                (seen.received, seen.sent) = (sample.received, sample.sent);
            }
        }
        // Après les autres liens : un DNS muet ne les retarde pas.
        for (host, names) in asked {
            match resolve(&host) {
                Ok(addresses) => _ = memory.known.insert(host.clone(), addresses),
                Err(error) => eprintln!("{host}: {error}"),
            }
            for name in names {
                if let Some(search) = searches.get_mut(&name) {
                    // Sans réponse, celles d'avant valent mieux que rien.
                    search.is_resolved = memory.known.contains_key(&host);
                }
            }
        }
        if !is_waiting {
            learn(&config, &network, tunnel.as_ref(), &mut memory);
            replace_file(&memory_file(), &serde_json::to_vec(&memory)?)?;
            return Ok(());
        }
        thread::sleep(Duration::from_secs(1));
    }
}

/// Retient les adresses des noms encore inconnus, pour le jour où le DNS manquera. Pas
/// pendant un tunnel complet, où certains noms sont figés.
fn learn(config: &Config, network: &Network, tunnel: Option<&Tunnel>, memory: &mut Memory) {
    if tunnel.is_some() {
        return;
    }
    for (_, link) in followed(config, network, None) {
        if let Some((host, _)) = name_of(link)
            && !memory.known.contains_key(host)
        {
            match resolve(host) {
                Ok(addresses) => _ = memory.known.insert(host.to_owned(), addresses),
                Err(error) => eprintln!("{host}: {error}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(endpoint: Option<&str>) -> Link {
        serde_json::from_value(serde_json::json!({
            "addresses": ["10.90.0.2"],
            "public_key": "",
            "endpoint": endpoint,
            "listen_port": null,
            "auto_start": true,
            "full_tunnel": {
                "allow": false,
                "dns": [],
                "allow_lan": true,
                "on_failure": "block",
            },
        }))
        .unwrap()
    }

    #[test]
    fn only_names_are_looked_up() {
        let name = |endpoint| {
            let link = link(endpoint);
            name_of(&link).map(|(host, port)| (host.to_owned(), port))
        };
        let expected = ("vpn.example.org".to_owned(), 51820);
        assert_eq!(name(Some("vpn.example.org:51820")), Some(expected));
        assert_eq!(name(Some("192.0.2.1:51820")), None);
        assert_eq!(name(Some("[2001:db8::1]:51820")), None);
        assert_eq!(name(None), None);
    }

    #[test]
    fn a_name_cannot_lead_to_this_pc() {
        for (address, expected) in [
            ("127.0.0.1", false),
            ("::1", false),
            ("0.0.0.0", false),
            ("224.0.0.1", false),
            ("192.168.1.20", true),
            ("2001:db8::1", true),
        ] {
            assert_eq!(is_plausible(&address.parse().unwrap()), expected);
        }
    }
}
