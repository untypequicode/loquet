//! Le serveur d'un partage, dans son propre service systemd (`unit.rs`). Il ne fait que lire,
//! et ne répond qu'aux adresses des destinataires, même si le pare-feu laissait passer
//! quelqu'un d'autre.
//!
//! Son entrée standard est le fichier ou le dossier partagé, déjà ouvert : il n'a pas besoin
//! d'en connaître le chemin. Sa sortie est un socket vers le programme qui l'a lancé.

use std::{
    collections::HashMap,
    env,
    ffi::c_int,
    fs::File,
    io::{self, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::net::{UnixDatagram, UnixStream},
    },
    path::Path,
    process,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use loquet::{
    protocol::{Connection, Reader, Recipient, Refusal, Request, Response, Share},
    url,
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    io::retry_on_intr,
    ioctl,
    net::{
        AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags,
        SocketType, bind, listen, sendmsg, socket_with, sockopt,
    },
    time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
        timerfd_settime,
    },
};
use serde::{Deserialize, Serialize};

use super::{
    files::{self, Found, Root, Shown},
    http::{self, Head, Method, Part},
    page,
    text::{ENGLISH, FRENCH, Texts},
};
use crate::{exchange, notify::Changes, tui};

/// Là où les navigateurs attendent un petit serveur.
const PORTS: std::ops::RangeInclusive<u16> = 8000..=8999;

/// Un navigateur en ouvre une demi-douzaine à la fois.
const MAX_CLIENTS: usize = 96;
/// Un destinataire ne doit pas prendre la place des autres, combien d'adresses qu'il ait.
const MAX_CLIENTS_EACH: usize = 24;
/// À plusieurs, ils le pourraient encore : les dernières places sont pour ceux qui ont peu de
/// connexions.
const RESERVED: usize = 32;
const FEW: usize = 4;

/// Le temps d'écrire une demande en entier.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Le temps qu'une connexion reste ouverte sans rien demander.
const IDLE_TIMEOUT: Duration = Duration::from_secs(20);
/// Le temps sans que rien n'avance. Un téléchargement lent avance toujours un peu.
const STALLED_TIMEOUT: Duration = Duration::from_secs(60);

const STACK: usize = 256 * 1024;

/// `loquetd` peut être en train de redémarrer.
const RETRIES: u32 = 10;

const LAUNCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Ce que demande le programme qui lance le serveur.
#[derive(Serialize, Deserialize)]
pub struct Job {
    pub with: Recipient,
    pub path: String,
    pub seconds: u64,
}

struct Site {
    root: Root,
    port: u16,
    /// Une seule liste de dossier est préparée à la fois : elle est écrite en mémoire.
    lists: Mutex<()>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    readers: Vec<Reader>,
    tailscale_name: Option<String>,
    /// Les adresses où ce serveur écoute.
    addresses: Vec<IpAddr>,
    clients: HashMap<u64, (IpAddr, TcpStream)>,
    last_client: u64,
}

/// Dans le journal, si quelqu'un l'écoute : `eprintln!` arrêterait le serveur sinon.
fn log(text: &str) {
    _ = writeln!(io::stderr(), "{text}");
}

/// Rend la main quand le partage est fini, ou n'a pas pu commencer.
pub fn run() -> Result<(), String> {
    let explain = |error: io::Error| error.to_string();
    let root = io::stdin().as_fd().try_clone_to_owned().map_err(explain)?;
    let launcher = io::stdout().as_fd().try_clone_to_owned().map_err(explain)?;
    let mut launcher = Connection::new(UnixStream::from(launcher), LAUNCH_TIMEOUT);
    let job: Job = launcher.receive().map_err(explain)?;
    let started = Changes::watch()
        .map_err(|error| Refusal::ShareFailed(error.to_string()))
        .and_then(|changes| Ok((changes, start(File::from(root), &job)?)));
    launcher.restart_timeout(LAUNCH_TIMEOUT);
    let (changes, (site, listeners, share)) = match started {
        Ok(started) => started,
        Err(refusal) => return launcher.send(&Response::Refused(refusal)).map_err(explain),
    };
    let number = share.number;
    let site = Arc::new(site);
    site.follow(&share);
    for listener in listeners {
        site.accept(listener).map_err(explain)?;
    }
    tell_systemd("READY=1", None).map_err(explain)?;
    // Personne ne saurait que ce partage existe : autant l'arrêter.
    if let Err(error) = launcher.send(&Response::Shared(share.clone())) {
        log(&format!("the share has no owner: {error}"));
        return Ok(());
    }
    drop(launcher);
    site.wait(number, &changes, share).map_err(explain)
}

/// Cherche un port, y écoute, puis demande à `loquetd` de l'ouvrir.
fn start(root: File, job: &Job) -> Result<(Site, Vec<TcpListener>, Share), Refusal> {
    let failed = |error: io::Error| Refusal::ShareFailed(error.to_string());
    let name = Path::new(&job.path)
        .file_name()
        .and_then(|name| name.to_str());
    let name = name.ok_or_else(|| Refusal::InvalidName(job.path.clone()))?;
    let root = Root::new(root, name.to_owned()).map_err(failed)?;
    let with = job.with.clone();
    let (addresses, avoid) = match ask(&Request::ShareWay { with }).map_err(failed)? {
        Response::ShareWay { addresses, avoid } => (addresses, avoid),
        other => return Err(refused(other)),
    };
    for port in PORTS {
        if avoid
            .iter()
            .any(|range| (range.from..=range.to).contains(&port))
        {
            continue;
        }
        let listeners: io::Result<Vec<TcpListener>> = addresses
            .iter()
            .map(|address| listen_at(*address, port))
            .collect();
        let listeners = match listeners {
            Ok(listeners) => listeners,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(failed(error)),
        };
        let request = Request::Share {
            with: job.with.clone(),
            path: job.path.clone(),
            is_folder: root.is_folder,
            port,
            addresses: addresses.clone(),
            seconds: job.seconds,
        };
        for (address, listener) in addresses.iter().zip(&listeners) {
            keep(*address, listener).map_err(failed)?;
        }
        match ask(&request).map_err(failed)? {
            Response::Shared(share) => {
                let site = Site {
                    root,
                    port,
                    lists: Mutex::new(()),
                    state: Mutex::new(State {
                        addresses,
                        ..State::default()
                    }),
                };
                return Ok((site, listeners, share));
            }
            Response::Refused(Refusal::PortTaken(_)) => {
                addresses.iter().copied().for_each(give_back);
            }
            other => return Err(refused(other)),
        }
    }
    Err(Refusal::NoFreePort)
}

fn refused(response: Response) -> Refusal {
    match response {
        Response::Refused(refusal) => refusal,
        _ => Refusal::ShareFailed("unexpected answer from loquetd".to_owned()),
    }
}

/// Ces demandes n'ont jamais besoin d'un mot de passe.
pub fn ask(request: &Request) -> io::Result<Response> {
    exchange(request, |_, _| ())
}

/// À cette adresse seulement. Le lien peut être encore éteint : l'ouverture va le démarrer.
fn listen_at(address: IpAddr, port: u16) -> io::Result<TcpListener> {
    let family = match address {
        IpAddr::V4(_) => AddressFamily::INET,
        IpAddr::V6(_) => AddressFamily::INET6,
    };
    let socket = socket_with(family, SocketType::STREAM, SocketFlags::CLOEXEC, None)?;
    // Pour reprendre un port qui vient de servir. Il reste impossible d'y être à deux.
    sockopt::set_socket_reuseaddr(&socket, true)?;
    match address {
        IpAddr::V4(_) => sockopt::set_ip_freebind(&socket, true)?,
        IpAddr::V6(_) => sockopt::set_ipv6_freebind(&socket, true)?,
    }
    bind(&socket, &SocketAddr::new(address, port))?;
    listen(&socket, 64)?;
    Ok(socket.into())
}

/// Donne à systemd une copie de ce socket, jusqu'à ce que l'accès soit fermé : si ce programme
/// plante, aucun autre ne peut prendre sa place entre-temps. À faire avant d'ouvrir l'accès.
fn keep(address: IpAddr, listener: &TcpListener) -> io::Result<()> {
    let message = format!("FDSTORE=1\nFDNAME={}\nFDPOLL=0", kept_name(address));
    tell_systemd(&message, Some(listener.as_fd()))?;
    // systemd ferme ce tube quand il a lu ce qui précède.
    let (mut closed, theirs) = io::pipe()?;
    tell_systemd("BARRIER=1", Some(theirs.as_fd()))?;
    drop(theirs);
    let within = Timespec {
        tv_sec: LAUNCH_TIMEOUT.as_secs() as i64,
        tv_nsec: 0,
    };
    let mut waited = [PollFd::new(&closed, PollFlags::IN)];
    if retry_on_intr(|| poll(&mut waited, Some(&within)))? == 0 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    closed.read(&mut [0]).map(drop)
}

fn give_back(address: IpAddr) {
    let message = format!("FDSTOREREMOVE=1\nFDNAME={}", kept_name(address));
    if let Err(error) = tell_systemd(&message, None) {
        log(&format!("{address}: {error}"));
    }
}

/// systemd refuse « : » dans un tel nom.
fn kept_name(address: IpAddr) -> String {
    address.to_string().replace(':', "_")
}

/// Voir `sd_notify(3)`.
fn tell_systemd(message: &str, fd: Option<BorrowedFd>) -> io::Result<()> {
    let Some(path) = env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let socket = UnixDatagram::unbound()?;
    socket.connect(Path::new(&path))?;
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds: Vec<BorrowedFd> = fd.into_iter().collect();
    if !fds.is_empty() {
        control.push(SendAncillaryMessage::ScmRights(&fds));
    }
    let content = [io::IoSlice::new(message.as_bytes())];
    sendmsg(&socket, &content, &mut control, SendFlags::NOSIGNAL)?;
    Ok(())
}

impl Site {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Attend la fin du partage. L'heure de la fin peut être repoussée.
    fn wait(self: &Arc<Self>, number: u64, changes: &Changes, first: Share) -> io::Result<()> {
        let timer = timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::CLOEXEC)?;
        let mut share = first;
        loop {
            // Compte la veille, au contraire du délai de `poll`.
            let once = Itimerspec {
                it_interval: Timespec::default(),
                it_value: Timespec {
                    tv_sec: share.seconds_left.max(1) as i64,
                    tv_nsec: 0,
                },
            };
            timerfd_settime(&timer, TimerfdTimerFlags::empty(), &once)?;
            let mut waited = [
                PollFd::new(&changes.0, PollFlags::IN),
                PollFd::new(&timer, PollFlags::IN),
            ];
            retry_on_intr(|| poll(&mut waited, None))?;
            if !waited[1].revents().is_empty() {
                return Ok(());
            }
            changes.forget()?;
            let end = tui::now() + Duration::from_secs(share.seconds_left);
            let Some(now) = current(number, end)? else {
                return Ok(());
            };
            share = now;
            self.follow(&share);
            self.listen_everywhere(number, &share);
        }
    }

    /// Ne garde que les connexions de ceux qui sont encore destinataires.
    fn follow(&self, share: &Share) {
        let mut state = self.state();
        state.readers.clone_from(&share.readers);
        state.tailscale_name.clone_from(&share.tailscale_name);
        for (address, stream) in state.clients.values() {
            if state.reader(address).is_none() {
                _ = stream.shutdown(Shutdown::Both);
            }
        }
    }

    /// Un lien a pu gagner une adresse, ou Tailscale revenir. `loquetd` ne l'ouvre qu'une fois
    /// que ce serveur y écoute. Un échec sera retenté au prochain changement.
    fn listen_everywhere(self: &Arc<Self>, number: u64, share: &Share) {
        for address in &share.to_serve {
            if self.state().addresses.contains(address) {
                continue;
            }
            if let Err(error) = self.listen_too(number, *address) {
                log(&format!("{address}: {error}"));
            }
        }
    }

    fn listen_too(self: &Arc<Self>, number: u64, address: IpAddr) -> io::Result<()> {
        let listener = listen_at(address, self.port)?;
        keep(address, &listener).inspect_err(|_| give_back(address))?;
        let request = Request::ShareServe {
            number,
            addresses: vec![address],
        };
        let answer = ask(&request);
        if !matches!(answer, Ok(Response::Changed { .. })) {
            give_back(address);
            return Err(io::Error::other(format!("{answer:?}")));
        }
        self.state().addresses.push(address);
        self.accept(listener)
    }

    fn accept(self: &Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let site = Arc::clone(self);
        let accept = move || {
            loop {
                match listener.accept() {
                    Ok((stream, peer)) => site.receive(stream, peer.ip().to_canonical()),
                    // Plus de descripteur libre, par exemple.
                    Err(_) => thread::sleep(Duration::from_millis(100)),
                }
            }
        };
        thread::Builder::new().stack_size(STACK).spawn(accept)?;
        Ok(())
    }

    /// Sert cette connexion dans son propre fil, ou la ferme aussitôt.
    fn receive(self: &Arc<Self>, stream: TcpStream, peer: IpAddr) {
        let id = {
            let mut state = self.state();
            // Le propriétaire qui essaie son propre lien a droit à une explication.
            let is_here = stream.local_addr().is_ok_and(|own| own.ip() == peer);
            let reader = state.reader(&peer);
            let others = state.clients.values().map(|(other, _)| other);
            let same = others.filter(|other| **other == peer || state.reader(other) == reader);
            let is_known = is_here || reader.is_some();
            if !(is_known && has_place(same.count(), state.clients.len())) {
                return;
            }
            let Ok(copy) = stream.try_clone() else {
                return;
            };
            state.last_client += 1;
            let id = state.last_client;
            state.clients.insert(id, (peer, copy));
            id
        };
        let site = Arc::clone(self);
        let serve = move || {
            let _forgotten = Forgotten(&site, id);
            // Une connexion coupée n'intéresse personne.
            _ = site.serve(&stream, peer);
        };
        if thread::Builder::new()
            .stack_size(STACK)
            .spawn(serve)
            .is_err()
        {
            self.state().clients.remove(&id);
        }
    }

    fn serve(&self, stream: &TcpStream, peer: IpAddr) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let own = stream.local_addr()?.ip().to_canonical();
        let mut received = Vec::new();
        loop {
            let head = match read_head(stream, &mut received)? {
                Some(Ok(text)) => http::parse(&text),
                Some(Err(status)) => Err(status),
                None => return Ok(()),
            };
            let (answer, method, keeps_alive) = match &head {
                Ok(head) => (
                    self.answer(head, own, own == peer),
                    head.method,
                    head.keeps_alive && !head.has_body,
                ),
                Err(status) => (
                    Answer::error(*status, ENGLISH.bad_request, &ENGLISH),
                    None,
                    false,
                ),
            };
            answer.send(stream, method == Some(Method::Head), keeps_alive)?;
            if !keeps_alive {
                return finish(stream);
            }
        }
    }

    fn answer(&self, head: &Head, own: IpAddr, is_this_pc: bool) -> Answer {
        let texts = match http::prefers_french(&head.accept_language) {
            true => &FRENCH,
            false => &ENGLISH,
        };
        if is_this_pc {
            return Answer::error(403, texts.this_pc, texts);
        }
        if let Some(host) = &head.host
            && !http::is_for_this_pc(host, own, self.state().tailscale_name.as_deref())
        {
            let file = (!self.root.is_folder).then_some(self.root.name.as_str());
            let (title, text) = texts.wrong_host;
            let text = text.replace("{}", &url::of(&url::host(&own), self.port, file));
            return Answer::error(421, (title, &text), texts);
        }
        if head.method.is_none() {
            let mut answer = Answer::error(405, texts.not_allowed, texts);
            answer.set("Allow", "GET, HEAD");
            return answer;
        }
        let missing = || Answer::error(404, texts.missing, texts);
        let Some(path) = http::path(&head.target) else {
            return missing();
        };
        match self.root.find(&path) {
            Found::File(shown) => Answer::file(shown, head),
            Found::Folder(folder) => {
                let _alone = self.lists.lock().unwrap_or_else(PoisonError::into_inner);
                match files::list(&folder) {
                    Ok(list) => {
                        let (name, parts) = (&self.root.name, &path.parts);
                        Answer::page(200, page::listing(name, parts, &list, texts))
                    }
                    Err(_) => missing(),
                }
            }
            Found::NeedsSlash => {
                let name = path.parts.last().map_or("", String::as_str);
                Answer::redirect(&format!("./{}/", url::encode(name.as_bytes())))
            }
            Found::Alone => {
                let name = url::encode(self.root.name.as_bytes());
                Answer::redirect(&format!("./{name}"))
            }
            Found::Missing => missing(),
            Found::Replaced => Answer::error(404, texts.replaced, texts),
        }
    }
}

impl State {
    /// Le destinataire qui a cette adresse.
    fn reader(&self, address: &IpAddr) -> Option<&str> {
        let mut readers = self.readers.iter();
        let reader = readers.find(|reader| reader.addresses.contains(address))?;
        Some(&reader.name)
    }
}

/// S'il reste une place à qui a déjà `same` des `all` connexions.
fn has_place(same: usize, all: usize) -> bool {
    let most = if same < FEW {
        MAX_CLIENTS
    } else {
        MAX_CLIENTS - RESERVED
    };
    same < MAX_CLIENTS_EACH && all < most
}

/// Oublie une connexion finie, même si son fil panique.
struct Forgotten<'a>(&'a Site, u64);

impl Drop for Forgotten<'_> {
    fn drop(&mut self) {
        self.0.state().clients.remove(&self.1);
    }
}

/// Où en est ce partage. Rien s'il est fini. Une erreur arrête le serveur : `loquetd` ne
/// pourrait plus lui dire de le faire.
fn current(number: u64, end: Duration) -> io::Result<Option<Share>> {
    let mut retries = 0;
    loop {
        let answer = ask(&Request::Shares);
        match answer {
            Ok(Response::Shares(shares)) => {
                let mut shares = shares.into_iter();
                return Ok(shares.find(|share| share.number == number));
            }
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(_) if tui::now() >= end => return Ok(None),
            Err(error) if retries == RETRIES => return Err(error),
            Err(_) => {
                retries += 1;
                thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

/// La prochaine demande, sans la ligne vide qui la finit. Rien si la connexion est finie.
/// `received` : ce qui est déjà arrivé, dont peut-être le début de la suivante.
pub fn read_head(
    mut stream: &TcpStream,
    received: &mut Vec<u8>,
) -> io::Result<Option<Result<Vec<u8>, http::Status>>> {
    const END: &[u8] = b"\r\n\r\n";
    let mut deadline = Instant::now() + IDLE_TIMEOUT;
    let mut has_started = false;
    loop {
        if let Some(end) = received.windows(END.len()).position(|bytes| bytes == END) {
            let rest = received.split_off(end + END.len());
            let mut head = std::mem::replace(received, rest);
            head.truncate(end);
            return Ok(Some(if head.len() > http::MAX_HEAD {
                Err(431)
            } else {
                Ok(head)
            }));
        }
        if received.len() > http::MAX_HEAD {
            return Ok(Some(Err(431)));
        }
        if !received.is_empty() && !has_started {
            has_started = true;
            deadline = Instant::now() + HEAD_TIMEOUT;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(has_started.then_some(Err(408)));
        }
        stream.set_read_timeout(Some(left))?;
        let mut chunk = [0; 4096];
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(length) => received.extend_from_slice(&chunk[..length]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
}

/// Ferme sans perdre la réponse : elle le serait si la suite de la demande arrivait après.
pub fn finish(mut stream: &TcpStream) -> io::Result<()> {
    stream.shutdown(Shutdown::Write)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut chunk = [0; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        stream.set_read_timeout(Some(left))?;
        if stream.read(&mut chunk)? == 0 {
            return Ok(());
        }
    }
}

pub struct Answer {
    status: http::Status,
    headers: Vec<(&'static str, String)>,
    body: Body,
}

enum Body {
    Text(String),
    /// Le début et la longueur.
    File(File, u64, u64),
    /// Seulement permis avec 304.
    None,
}

impl Answer {
    fn new(status: http::Status, body: Body) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body,
        }
    }

    pub fn set(&mut self, name: &'static str, value: impl Into<String>) {
        self.headers.push((name, value.into()));
    }

    /// Pour un programme.
    pub fn json(content: &impl Serialize) -> Self {
        let text = serde_json::to_string(content).expect("always valid JSON");
        let mut answer = Self::new(200, Body::Text(text));
        answer.set("Content-Type", "application/json");
        answer.set("Cache-Control", "no-store");
        answer
    }

    pub fn page(status: http::Status, page: String) -> Self {
        let mut answer = Self::new(status, Body::Text(page));
        answer.set("Content-Type", "text/html; charset=utf-8");
        answer.set("Content-Security-Policy", page::POLICY);
        answer.set("Cache-Control", "no-store");
        answer.set("Vary", "Accept-Language");
        answer
    }

    pub fn error(status: http::Status, text: (&str, &str), texts: &Texts) -> Self {
        Self::page(status, page::error(text, texts))
    }

    /// `location` : relative, pour ne jamais mener ailleurs.
    fn redirect(location: &str) -> Self {
        let mut answer = Self::new(302, Body::Text(String::new()));
        answer.set("Location", location);
        answer.set("Cache-Control", "no-store");
        answer
    }

    fn file(shown: Shown, head: &Head) -> Self {
        let modified = http_date(shown.modified);
        let is_known = match &head.if_none_match {
            Some(tags) => tags
                .split(',')
                .map(str::trim)
                .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == shown.tag),
            None => head.if_modified_since.is_some() && head.if_modified_since == modified,
        };
        // Reprendre un fichier qui a changé donnerait un mélange des deux.
        let is_same = head.if_range.as_ref().is_none_or(|known| {
            *known == shown.tag || modified.as_ref().is_some_and(|date| known == date)
        });
        let range = head.range.as_deref();
        let range = range.filter(|_| is_same && head.method == Some(Method::Get));
        let mut answer = if is_known {
            Self::new(304, Body::None)
        } else {
            match http::range(range, shown.size) {
                Part::Whole => Self::new(200, Body::File(shown.file, 0, shown.size)),
                Part::Some(from, length) => {
                    let mut answer = Self::new(206, Body::File(shown.file, from, length));
                    let last = from + length - 1;
                    answer.set(
                        "Content-Range",
                        format!("bytes {from}-{last}/{}", shown.size),
                    );
                    answer
                }
                Part::Outside => {
                    let mut answer = Self::new(416, Body::Text(String::new()));
                    answer.set("Content-Range", format!("bytes */{}", shown.size));
                    return answer;
                }
            }
        };
        answer.set("Content-Type", shown.kind);
        answer.set("Accept-Ranges", "bytes");
        answer.set("ETag", shown.tag);
        if let Some(modified) = modified {
            answer.set("Last-Modified", modified);
        }
        // Le navigateur demande à chaque fois si le fichier a changé.
        answer.set("Cache-Control", "private, no-cache");
        answer
    }

    pub fn send(self, stream: &TcpStream, is_head: bool, keeps_alive: bool) -> io::Result<()> {
        stream.set_nonblocking(true)?;
        self.send_all(&mut Sending::new(stream)?, is_head, keeps_alive)?;
        stream.set_nonblocking(false)
    }

    fn send_all(self, to: &mut Sending, is_head: bool, keeps_alive: bool) -> io::Result<()> {
        let mut text = format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status));
        let mut set = |name: &str, value: &str| text += &format!("{name}: {value}\r\n");
        for (name, value) in &self.headers {
            set(name, value);
        }
        match &self.body {
            Body::Text(body) => set("Content-Length", &body.len().to_string()),
            Body::File(_, _, length) => set("Content-Length", &length.to_string()),
            Body::None => {}
        }
        if let Some(date) = http_date(jiff::Timestamp::now().as_second()) {
            set("Date", &date);
        }
        set(
            "Connection",
            if keeps_alive { "keep-alive" } else { "close" },
        );
        // Une page d'ailleurs ne peut ni deviner un type, ni montrer ou reprendre ce contenu.
        set("X-Content-Type-Options", "nosniff");
        set("Cross-Origin-Resource-Policy", "same-origin");
        set("X-Frame-Options", "SAMEORIGIN");
        set("Referrer-Policy", "no-referrer");
        text += "\r\n";
        to.text(&text)?;
        match self.body {
            Body::File(file, from, length) if !is_head => to.file(&file, from, length),
            Body::Text(body) if !is_head => to.text(&body),
            _ => Ok(()),
        }
    }
}

/// Un envoi en cours. Seul celui dont plus rien n'avance est abandonné : un téléchargement
/// lent reçoit toujours un peu.
struct Sending<'a> {
    stream: &'a TcpStream,
    /// Ce que l'autre n'a pas encore reçu, en octets.
    queued: c_int,
    advanced: Instant,
}

impl<'a> Sending<'a> {
    fn new(stream: &'a TcpStream) -> io::Result<Self> {
        Ok(Self {
            queued: queued(stream)?,
            advanced: Instant::now(),
            stream,
        })
    }

    fn text(&mut self, text: &str) -> io::Result<()> {
        let mut left = text.as_bytes();
        while !left.is_empty() {
            let sent = self.step(|mut stream| stream.write(left))?;
            left = &left[sent..];
        }
        Ok(())
    }

    /// Du disque au réseau par le noyau, sans rien garder en mémoire.
    fn file(&mut self, file: &File, from: u64, length: u64) -> io::Result<()> {
        const CHUNK: u64 = 1024 * 1024;
        let mut at = from;
        let end = from + length;
        while at < end {
            let size = (end - at).min(CHUNK) as usize;
            self.step(|stream| Ok(rustix::fs::sendfile(stream, file, Some(&mut at), size)?))?;
        }
        Ok(())
    }

    /// Attend qu'il y ait de la place, puis envoie un peu.
    fn step(&mut self, mut send: impl FnMut(&TcpStream) -> io::Result<usize>) -> io::Result<usize> {
        loop {
            match send(self.stream) {
                // Le fichier a raccourci : fermer dit que la fin manque.
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(sent) => {
                    self.queued = queued(self.stream)?;
                    self.advanced = Instant::now();
                    return Ok(sent);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            // La place peut manquer longtemps alors que l'autre reçoit : on regarde souvent.
            let often = Timespec {
                tv_sec: 2,
                tv_nsec: 0,
            };
            let mut waited = [PollFd::new(self.stream, PollFlags::OUT)];
            retry_on_intr(|| poll(&mut waited, Some(&often)))?;
            let queued = queued(self.stream)?;
            if queued < self.queued {
                self.advanced = Instant::now();
            }
            self.queued = queued;
            if self.advanced.elapsed() >= STALLED_TIMEOUT {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    }
}

/// Voir `SIOCOUTQ` dans `tcp(7)`.
fn queued(stream: &TcpStream) -> io::Result<c_int> {
    const SIOCOUTQ: ioctl::Opcode = 0x5411;
    // SAFETY: pour un socket TCP, cette demande écrit un `int`, et rien d'autre.
    Ok(unsafe { ioctl::ioctl(stream, ioctl::Getter::<SIOCOUTQ, c_int>::new()) }?)
}

fn http_date(seconds: i64) -> Option<String> {
    let time = jiff::Timestamp::from_second(seconds).ok()?;
    let time = time.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    Some(time.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string())
}

fn reason(status: http::Status) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        302 => "Found",
        304 => "Not Modified",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        416 => "Range Not Satisfiable",
        421 => "Misdirected Request",
        431 => "Request Header Fields Too Large",
        505 => "HTTP Version Not Supported",
        _ => "Bad Request",
    }
}

/// Lancé par systemd quand le serveur s'est arrêté, même brutalement : `loquetd` voit qu'il ne
/// tourne plus, et referme son port.
pub fn ended() -> Result<(), String> {
    let mut last = String::new();
    for _ in 0..RETRIES {
        match ask(&Request::Refresh) {
            Ok(_) => return Ok(()),
            Err(error) => last = error.to_string(),
        }
        thread::sleep(Duration::from_secs(1));
    }
    log(&format!("cannot close the share: {last}"));
    process::exit(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_takes_every_place() {
        assert!(has_place(23, 63));
        assert!(!has_place(24, 30));
        // Trois autres ont tout ce qu'ils peuvent avoir.
        assert!(!has_place(10, 64) && has_place(0, 72) && has_place(3, 95));
        assert!(!has_place(0, 96));
    }

    #[test]
    fn a_date_is_the_one_of_http() {
        let date = http_date(784_111_777).unwrap();
        assert_eq!(date, "Sun, 06 Nov 1994 08:49:37 GMT");
    }

    #[test]
    fn a_file_that_changed_is_sent_whole() {
        let answer = |if_range: &str| {
            let path = std::env::temp_dir().join(format!("loquet-range-{}", process::id()));
            std::fs::write(&path, "0123456789").unwrap();
            let shown = Shown {
                file: File::open(&path).unwrap(),
                size: 10,
                kind: "text/plain".to_owned(),
                tag: "\"a\"".to_owned(),
                modified: 784_111_777,
            };
            let head = Head {
                method: Some(Method::Get),
                range: Some("bytes=4-".to_owned()),
                if_range: Some(if_range.to_owned()),
                ..Head::default()
            };
            Answer::file(shown, &head).status
        };
        assert_eq!(answer("\"a\""), 206);
        assert_eq!(answer("Sun, 06 Nov 1994 08:49:37 GMT"), 206);
        assert_eq!(answer("\"b\""), 200);
        assert_eq!(answer("W/\"a\""), 200);
    }
}
