//! Le relais de Loquet : il transmet les paquets WireGuard d'un PC à l'autre sans pouvoir
//! les lire. Voir l'ADR 8.

mod admin;
mod key;
mod limits;
mod messages;
mod packet;
mod relay;
mod routes;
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
use key::Key;
use messages::Messages;
use relay::{MAX_PACKET, Relay};
use store::{State, Store};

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

    let request = match arguments.as_slice() {
        [] => {
            return match run(&directory) {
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

fn run(directory: &Path) -> io::Result<()> {
    let port = match env::var("LOQUET_RELAY_PORT") {
        Ok(port) => port
            .parse()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| io::Error::other("LOQUET_RELAY_PORT is not a port"))?,
        Err(_) => DEFAULT_PORT,
    };
    let explain = |error| io::Error::other(format!("{}: {error}", directory.display()));
    let store = Store::open(directory).map_err(explain)?;
    let mut state = store.state().map_err(explain)?;
    let mut relay = Relay::new(store.private_key().map_err(explain)?, Instant::now());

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
    let keys: Vec<Key> = state.keys.iter().copied().collect();
    let pairs: Vec<(Key, Key)> = state.pairs.iter().copied().collect();
    relay.allow(&keys, &pairs, Instant::now());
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
    let result = match request {
        Request::Health => return Answer::Done,
        Request::Show => return Answer::Shown(overview(relay, state, port)),
        Request::Allow(a, b) if a == own || b == own => Err(Refusal::OwnKey),
        Request::Allow(a, b) => changed.allow(a, b),
        Request::Remove(key) => changed.remove(&key),
        Request::Separate(a, b) => changed.separate(a, b),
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
            Answer::Done
        }
        Err(refusal) => Answer::Refused(refusal),
    }
}

fn overview(relay: &Relay, state: &State, port: u16) -> Overview {
    let now = Instant::now();
    Overview {
        key: relay.public_key(),
        port,
        peers: state
            .keys
            .iter()
            .map(|key| PeerOverview {
                key: *key,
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
