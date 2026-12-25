//! Le relais de Loquet : il transmet les paquets WireGuard d'un PC à l'autre sans pouvoir
//! les lire. Voir l'ADR 8.

mod admin;
mod ip;
mod limits;
mod mac1;
mod messages;
mod packet;
mod relay;
mod routes;
mod state;
mod store;

#[cfg(test)]
mod tests;

use std::{
    env, fs,
    io::{self, Write as _},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::retry_on_intr,
    net::{
        AddressFamily, SocketFlags, SocketType, bind, socket_with,
        sockopt::{
            Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery, set_ip_mtu_discover, set_ipv6_mtu_discover,
            set_ipv6_v6only, set_socket_recv_buffer_size, set_socket_send_buffer_size,
        },
    },
};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    low_level::pipe,
};

use admin::{Answer, Overview, PeerOverview, Refusal, Request};
use loquet_control::{
    DEFAULT_LIFETIME, Envelope, Invitation, Key, MAX_LIFETIME, MAX_MESSAGE, Secret, is_endpoint,
};
use messages::Messages;
use relay::{MAX_PACKET, Question, Relay};
use state::State;
use store::{Store, unix_time};

const DEFAULT_PORT: u16 = 51877;

const TICK: Duration = Duration::from_secs(1);

/// Une panne de courant fait perdre au plus ce temps de [`relay::Memory`].
const MEMORY_EVERY: Duration = Duration::from_secs(10);

/// Les paquets lus d'affilée avant de regarder le reste.
const BATCH: usize = 512;

/// Le noyau en donne moins si le serveur le limite.
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

const USAGE_ERROR: u8 = 2;

fn main() -> ExitCode {
    let messages = Messages::from_env();
    let directory = env::var_os("LOQUET_RELAY_DATA").map_or("/data".into(), PathBuf::from);
    let arguments: Vec<String> = env::args_os()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let key = |text: &str| Key::try_from(text.to_owned()).ok();
    let port = match port() {
        Ok(port) => port,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(USAGE_ERROR);
        }
    };

    let request = match arguments.as_slice() {
        [] => {
            return match run(&directory, port) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("{error}");
                    ExitCode::FAILURE
                }
            };
        }
        ["show"] => Some(Request::Show),
        ["health"] => Some(Request::Health),
        ["allow", a, b] => key(a).zip(key(b)).map(|(a, b)| Request::Allow(a, b)),
        ["remove", a] => key(a).map(Request::Remove),
        ["remove", a, b] => key(a).zip(key(b)).map(|(a, b)| Request::Separate(a, b)),
        ["invite", options @ ..] => match invitation(options, port, messages) {
            Ok(request) => Some(request),
            Err(explain) => {
                eprintln!("{explain}");
                return ExitCode::from(USAGE_ERROR);
            }
        },
        ["-h" | "--help"] => {
            _ = writeln!(io::stdout(), "{}", messages.usage);
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{}", messages.usage);
            return ExitCode::from(USAGE_ERROR);
        }
    };
    let Some(request) = request else {
        eprintln!("{}", messages.invalid_key);
        return ExitCode::from(USAGE_ERROR);
    };
    match admin::ask(&directory, &request) {
        Ok(Answer::Done) => ExitCode::SUCCESS,
        Ok(Answer::Shown(overview)) => {
            _ = writeln!(io::stdout(), "{}", messages.overview(&overview));
            ExitCode::SUCCESS
        }
        Ok(Answer::Invited(code)) => {
            // Le code seul sur la sortie, pour pouvoir le copier ou l'envoyer ailleurs.
            eprintln!("{}", messages.invited);
            _ = writeln!(io::stdout(), "{code}");
            ExitCode::SUCCESS
        }
        Ok(Answer::Refused(refusal)) => {
            eprintln!("{}", messages.refusal(&refusal));
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{} ({error})", messages.not_running);
            ExitCode::FAILURE
        }
    }
}

/// Le port UDP du relais.
fn port() -> io::Result<u16> {
    let Ok(port) = env::var("LOQUET_RELAY_PORT") else {
        return Ok(DEFAULT_PORT);
    };
    let port = port.parse().ok().filter(|port| *port != 0);
    port.ok_or_else(|| io::Error::other("LOQUET_RELAY_PORT is not a port"))
}

/// Le réseau demandé par l'administrateur, comme `10.91.0.0/16`.
fn network() -> io::Result<Option<Ipv4Addr>> {
    let Ok(text) = env::var("LOQUET_RELAY_NETWORK") else {
        return Ok(None);
    };
    let network = text.strip_suffix("/16").and_then(|text| text.parse().ok());
    let network = network.filter(|network: &Ipv4Addr| {
        network.is_private() && matches!(network.octets(), [_, _, 0, 0])
    });
    let explain = "LOQUET_RELAY_NETWORK is not a private /16 network such as 10.91.0.0/16";
    network.map(Some).ok_or_else(|| io::Error::other(explain))
}

/// `[--for <durée>] [<serveur>[:<port>]]`. Sans serveur, celui de la variable.
fn invitation(options: &[&str], port: u16, messages: &Messages) -> Result<Request, &'static str> {
    let (mut seconds, mut endpoint) = (DEFAULT_LIFETIME, None);
    let mut options = options.iter();
    while let Some(option) = options.next() {
        if *option == "--for" {
            let duration = options.next().and_then(|text| duration(text));
            seconds = duration.ok_or(messages.bad_duration)?;
        } else if option.starts_with('-') || endpoint.is_some() {
            return Err(messages.usage);
        } else {
            endpoint = Some((*option).to_owned());
        }
    }
    let endpoint = endpoint.or_else(|| {
        let known = env::var("LOQUET_RELAY_ENDPOINT").ok();
        known.filter(|known| !known.is_empty())
    });
    let mut endpoint = endpoint.ok_or(messages.no_endpoint)?;
    if !is_endpoint(&endpoint) {
        endpoint = match endpoint.parse::<Ipv6Addr>() {
            Ok(address) => format!("[{address}]:{port}"),
            Err(_) => format!("{endpoint}:{port}"),
        };
    }
    Ok(Request::Invite { endpoint, seconds })
}

/// `30min`, `24h` ou `7d`, en secondes.
fn duration(text: &str) -> Option<u32> {
    let digits = text.find(|c: char| !c.is_ascii_digit())?;
    let unit = match &text[digits..] {
        "min" => 60,
        "h" => 60 * 60,
        "d" | "j" => 24 * 60 * 60,
        _ => return None,
    };
    let seconds = text[..digits].parse::<u32>().ok()?.checked_mul(unit)?;
    (1..=MAX_LIFETIME).contains(&seconds).then_some(seconds)
}

fn run(directory: &Path, port: u16) -> io::Result<()> {
    let explain = |error| io::Error::other(format!("{}: {error}", directory.display()));
    let store = Store::open(directory).map_err(explain)?;
    let mut state = store.state().map_err(explain)?;
    let known = state.clone();
    state.choose_network(network()?).map_err(io::Error::other)?;
    if state != known {
        store.save(&state).map_err(explain)?;
    }
    let private_key = store.private_key().map_err(explain)?;
    let mut relay = Relay::new(private_key, state.control(), Instant::now());

    let socket = Socket::open(port)?;
    let admin_socket = directory.join(admin::SOCKET);
    _ = fs::remove_file(&admin_socket);
    let listener = UnixListener::bind(&admin_socket).map_err(explain)?;
    listener.set_nonblocking(true)?;
    let (stop, stop_sender) = UnixStream::pair()?;
    for signal in [SIGTERM, SIGINT] {
        pipe::register(signal, stop_sender.try_clone()?)?;
    }
    // Pas `println!`, qui panique si personne ne lit.
    let key = relay.public_key();
    _ = writeln!(
        io::stdout(),
        "listening on UDP port {port}, public key {key}"
    );

    let mut send = |to, bytes: &[u8]| socket.send(to, bytes);
    allow(&mut relay, &state);
    relay.restore(&store.memory(), Instant::now(), &mut send);

    let mut packet = vec![0; MAX_PACKET];
    let mut next_tick = Instant::now() + TICK;
    let mut memory_saved = Instant::now();
    loop {
        let wait = next_tick.saturating_duration_since(Instant::now());
        let wait = Timespec::try_from(wait).expect("a second at most");
        let mut ready = [
            PollFd::new(&socket.socket, PollFlags::IN),
            PollFd::new(&listener, PollFlags::IN),
            PollFd::new(&stop, PollFlags::IN),
        ];
        retry_on_intr(|| poll(&mut ready, Some(&wait)))?;
        let [packets, admin, stopping] = ready.map(|fd| !fd.revents().is_empty());
        let now = Instant::now();

        for _ in 0..if packets { BATCH } else { 0 } {
            match socket.socket.recv_from(&mut packet) {
                Ok((length, from)) => {
                    let from = SocketAddr::new(from.ip().to_canonical(), from.port());
                    relay.receive(from, &packet[..length], now, &mut send);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {}
            }
        }
        for question in relay.take_questions() {
            answer_pc(&question, &mut relay, &mut state, &store, &mut send);
        }
        if admin && let Ok((client, _)) = listener.accept() {
            let answered = admin::serve(client, |request| {
                answer(request, &mut relay, &mut state, &store, port)
            });
            if let Err(error) = answered {
                eprintln!("admin: {error}");
            }
        }
        if now >= next_tick {
            relay.tick(now, &mut send);
            // Une invitation expirée ne se présente plus : le fichier suivra.
            if state.expire(unix_time()) {
                allow(&mut relay, &state);
            }
            next_tick = now + TICK;
        }
        if (stopping || now >= memory_saved + MEMORY_EVERY) && relay.take_changed() {
            if let Err(error) = store.save_memory(relay.memory(now)) {
                eprintln!("memory.json: {error}");
            }
            memory_saved = now;
        }
        if stopping {
            return Ok(());
        }
    }
}

fn allow(relay: &mut Relay, state: &State) {
    relay.allow(&state.heard_keys(), &state.pairs(), Instant::now());
}

/// La demande d'un PC, reçue dans sa session. Sans réponse, il recommencera.
fn answer_pc(
    question: &Question,
    relay: &mut Relay,
    state: &mut State,
    store: &Store,
    send: &mut impl relay::Send,
) {
    if question.message.len() > MAX_MESSAGE {
        return;
    }
    let Ok(Envelope { id, body }) = serde_json::from_slice(&question.message) else {
        return;
    };
    if matches!(body, loquet_control::Request::Register { key, .. } if key == relay.public_key()) {
        return;
    }
    let mut changed = state.clone();
    let body = changed.answer(question.from, body, unix_time());
    if changed != *state {
        if let Err(error) = store.save(&changed) {
            eprintln!("state.json: {error}");
            return;
        }
        *state = changed;
    }
    // D'abord la réponse : un PC qui n'a plus de paire est oublié juste après.
    if let Ok(answer) = serde_json::to_vec(&Envelope { id, body }) {
        relay.answer(question, &answer, send);
    }
    allow(relay, state);
}

fn answer(
    request: Request,
    relay: &mut Relay,
    state: &mut State,
    store: &Store,
    port: u16,
) -> Answer {
    let mut changed = state.clone();
    let own = relay.public_key();
    let mut code = None;
    let result = match request {
        Request::Health => return Answer::Done,
        Request::Show => return Answer::Shown(overview(relay, state, port)),
        Request::Allow(a, b) if a == own || b == own => Err(Refusal::OwnKey),
        Request::Allow(a, b) => changed.allow(a, b),
        Request::Remove(key) => changed.remove(&key),
        Request::Separate(a, b) => changed.separate(a, b),
        Request::Invite { endpoint, .. } if !is_endpoint(&endpoint) => Err(Refusal::BadEndpoint),
        Request::Invite { endpoint, seconds } => {
            let now = unix_time();
            let invited = Secret::random().ok().and_then(|secret| {
                let address = changed.invite(secret.ticket(), None, seconds, now).ok()?;
                Some(Invitation {
                    relay: own,
                    endpoint,
                    control: changed.control(),
                    address,
                    expires: now + u64::from(seconds),
                    secret,
                    inviter: None,
                })
            });
            let invited = invited.ok_or(Refusal::Full);
            invited.map(|invitation| code = Some(invitation.code()))
        }
    };
    let saved = result.and_then(|()| {
        store
            .save(&changed)
            .map_err(|error| Refusal::SaveFailed(error.to_string()))
    });
    match saved {
        Ok(()) => {
            *state = changed;
            allow(relay, state);
            code.map_or(Answer::Done, Answer::Invited)
        }
        Err(refusal) => Answer::Refused(refusal),
    }
}

fn overview(relay: &Relay, state: &State, port: u16) -> Overview {
    let now = Instant::now();
    Overview {
        key: relay.public_key(),
        port,
        control: state.control(),
        invitations: state.open_invitations(),
        peers: state
            .keys()
            .map(|(key, registered)| PeerOverview {
                key: *key,
                registered: *registered,
                online: relay
                    .presence(key, now)
                    .map(|presence| (presence.address, presence.heard.as_secs())),
                friends: state.friends(key).collect(),
            })
            .collect(),
    }
}

/// Un seul port UDP, en IPv6 et en IPv4, ou en IPv4 seule si le serveur n'a pas mieux.
struct Socket {
    socket: UdpSocket,
    is_ipv6: bool,
}

impl Socket {
    fn open(port: u16) -> io::Result<Self> {
        let open = |family, address: SocketAddr| -> io::Result<UdpSocket> {
            let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
            let socket = socket_with(family, SocketType::DGRAM, flags, None)?;
            // Un paquet trop grand pour la suite du chemin est coupé en deux, comme le fait
            // WireGuard, plutôt que perdu.
            set_ip_mtu_discover(&socket, Ipv4PathMtuDiscovery::DONT)?;
            if family == AddressFamily::INET6 {
                set_ipv6_v6only(&socket, false)?;
                set_ipv6_mtu_discover(&socket, Ipv6PathMtuDiscovery::DONT)?;
            }
            _ = set_socket_recv_buffer_size(&socket, SOCKET_BUFFER);
            _ = set_socket_send_buffer_size(&socket, SOCKET_BUFFER);
            bind(&socket, &address)?;
            Ok(socket.into())
        };
        let any = (Ipv6Addr::UNSPECIFIED, port).into();
        open(AddressFamily::INET6, any)
            .or_else(|_| {
                let any = (Ipv4Addr::UNSPECIFIED, port).into();
                open(AddressFamily::INET, any)
            })
            .and_then(|socket| {
                Ok(Self {
                    is_ipv6: socket.local_addr()?.is_ipv6(),
                    socket,
                })
            })
    }

    /// Un paquet perdu est l'affaire de WireGuard, qui le renvoie au besoin.
    fn send(&self, to: SocketAddr, bytes: &[u8]) {
        let to = match to {
            SocketAddr::V4(to) if self.is_ipv6 => (to.ip().to_ipv6_mapped(), to.port()).into(),
            to => to,
        };
        _ = self.socket.send_to(bytes, to);
    }
}
