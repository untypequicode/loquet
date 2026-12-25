//! Porte les demandes de ce PC à ses relais, et leurs réponses à `loquetd`.
//!
//! C'est un service à part (`loquet-relay-sync`), le seul de Loquet qui parle au réseau : il a
//! son propre compte, ne lit aucune clé, et s'arrête quand il n'y a plus rien à demander.

use std::{
    error::Error,
    fs, io,
    net::UdpSocket,
    os::unix::net::UnixStream,
    thread,
    time::{Duration, Instant, SystemTime},
};

use loquet::protocol::{
    Connection, OPENINGS_CHANGED_PATH, RelayTask, Request, Response, SOCKET_PATH,
};
use loquet_control::{Answer, Envelope, MAX_MESSAGE};

use crate::REFRESH_TIMEOUT;

/// Le compte du service, dans `nix/relays.nix`.
const ACCOUNT: &str = "loquet-relay-sync";

pub fn account() -> io::Result<u32> {
    account_of(ACCOUNT)
}

/// Le numéro de ce compte. NixOS les met tous dans ce fichier.
pub fn account_of(name: &str) -> io::Result<u32> {
    let accounts = fs::read_to_string("/etc/passwd")?;
    let mut accounts = accounts.lines().map(|line| line.split(':'));
    let account = accounts.find_map(|mut fields| {
        (fields.next() == Some(name)).then(|| fields.nth(1)?.parse().ok())?
    });
    // Jamais root : il perdrait le droit de demander autre chose.
    account
        .filter(|account| *account != 0)
        .ok_or_else(|| io::Error::other(format!("no account {name}")))
}

/// Pour chaque envoi d'une même demande.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(1);
const TRIES: usize = 3;

/// Un relais peut toujours répondre quelque chose de nouveau : il ne doit pas occuper ce PC.
const MIN_PAUSE: Duration = Duration::from_secs(1);

/// Vite au début, quand quelqu'un attend devant son écran, puis de moins en moins.
fn pause(quiet_rounds: u32) -> Duration {
    Duration::from_secs(match quiet_rounds {
        0..20 => 1,
        20..120 => 5,
        _ => 30,
    })
}

pub fn run() -> Result<(), Box<dyn Error>> {
    let mut quiet_rounds = 0;
    loop {
        let seen = last_change();
        let tasks = match ask(&Request::RelayWork)? {
            Response::RelayWork(tasks) => tasks,
            other => return Err(format!("{other:?}").into()),
        };
        if tasks.is_empty() {
            // Relancé aussitôt s'il reste quelque chose : pas plus d'une fois par seconde.
            thread::sleep(Duration::from_secs(1));
            return Ok(());
        }
        let mut changed = false;
        let mut silent = Vec::new();
        for task in tasks {
            if silent.contains(&task.link) {
                continue;
            }
            // Un lien encore arrêté, un relais en panne : la suite n'aurait pas plus de réponse.
            let Some(answer) = exchange(&task) else {
                silent.push(task.link);
                continue;
            };
            let answer = Request::RelayAnswer {
                link: task.link,
                ask: task.ask,
                answer,
            };
            if let Response::RelayAnswered { news } = ask(&answer)? {
                changed |= news;
            }
        }
        quiet_rounds = if changed { 0 } else { quiet_rounds + 1 };
        thread::sleep(MIN_PAUSE);
        if !changed {
            let until = Instant::now() + pause(quiet_rounds) - MIN_PAUSE;
            while Instant::now() < until {
                thread::sleep(Duration::from_secs(1));
                // Une nouvelle demande n'attend pas.
                if last_change() != seen {
                    quiet_rounds = 0;
                    break;
                }
            }
        }
    }
}

fn last_change() -> Option<SystemTime> {
    fs::metadata(OPENINGS_CHANGED_PATH).ok()?.modified().ok()
}

fn ask(request: &Request) -> io::Result<Response> {
    let mut service = Connection::new(UnixStream::connect(SOCKET_PATH)?, REFRESH_TIMEOUT);
    service.send(request)?;
    service.receive()
}

/// Vrai si l'adresse du relais mène bien à ce lien. Sinon, la demande partirait en clair vers
/// une autre machine du réseau, qui pourrait y répondre.
fn is_routed(task: &RelayTask) -> bool {
    // Une adresse IPv4 y est écrite dans l'ordre des octets de la machine.
    let target = format!("{:08X}", u32::from_ne_bytes(task.to.ip().octets()));
    let routes = fs::read_to_string("/proc/net/route").unwrap_or_default();
    routes.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.first() == Some(&task.link.as_str())
            && fields.get(1) == Some(&target.as_str())
            && fields.get(7) == Some(&"FFFFFFFF")
    })
}

/// Rien si le relais ne répond pas.
fn exchange(task: &RelayTask) -> Option<Answer> {
    if !is_routed(task) {
        return None;
    }
    // Les réponses en retard d'une autre demande n'ont pas ce port.
    let socket = UdpSocket::bind((task.from, 0)).ok()?;
    socket.connect(task.to).ok()?;
    let id = socket.local_addr().ok()?.port().into();
    let message = serde_json::to_vec(&Envelope {
        id,
        body: &task.ask,
    });
    let message = message.ok()?;
    let mut buffer = [0; MAX_MESSAGE];
    for _ in 0..TRIES {
        socket.send(&message).ok()?;
        let until = Instant::now() + ANSWER_TIMEOUT;
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            socket
                .set_read_timeout(Some(left.max(Duration::from_millis(1))))
                .ok()?;
            let Ok(length) = socket.recv(&mut buffer) else {
                break;
            };
            let answer = serde_json::from_slice::<Envelope<Answer>>(&buffer[..length]);
            if let Ok(answer) = answer
                && answer.id == id
            {
                return Some(answer.body);
            }
        }
    }
    None
}
