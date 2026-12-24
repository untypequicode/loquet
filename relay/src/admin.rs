//! Les commandes de l'administrateur, comme `docker compose exec loquet-relay loquet-relay
//! show` : une demande puis une réponse au relais qui tourne, par un socket que seul son
//! compte peut ouvrir.

use std::{
    io::{self, BufRead as _, BufReader, Read as _, Write as _},
    net::{Ipv4Addr, SocketAddr},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use loquet_control::{Key, Registered};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const SOCKET: &str = "admin.sock";

/// Le relais ne fait rien d'autre pendant ce temps.
const SERVER_TIMEOUT: Duration = Duration::from_millis(500);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_REQUEST_BYTES: u64 = 4096;
const MAX_ANSWER_BYTES: u64 = 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub enum Request {
    Show,
    Allow(Key, Key),
    Remove(Key),
    Separate(Key, Key),
    /// Une invitation pour un premier PC, ou un autre administrateur.
    Invite {
        /// Où les PC joignent le relais, `serveur:port`.
        endpoint: String,
        seconds: u32,
    },
    Health,
}

#[derive(Serialize, Deserialize)]
pub enum Answer {
    Done,
    Shown(Overview),
    /// Le code, qui ne sera plus affiché.
    Invited(String),
    Refused(Refusal),
}

#[derive(Serialize, Deserialize)]
pub struct Overview {
    pub key: Key,
    pub port: u16,
    /// Le réseau dont le relais donne les adresses, un /16.
    pub control: Ipv4Addr,
    pub invitations: usize,
    pub peers: Vec<PeerOverview>,
}

#[derive(Serialize, Deserialize)]
pub struct PeerOverview {
    pub key: Key,
    /// Celle que lui a donnée le relais, et s'il peut en inviter d'autres.
    pub registered: Registered,
    /// D'où il parle, et les secondes depuis son dernier signe, s'il est joignable.
    pub online: Option<(SocketAddr, u64)>,
    pub friends: Vec<Key>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub enum Refusal {
    SameKey,
    /// C'est celle du relais.
    OwnKey,
    UnknownKey,
    UnknownPair,
    /// Ce n'est pas `serveur:port`.
    BadEndpoint,
    Full,
    SaveFailed(String),
}

pub fn serve(client: UnixStream, answer: impl FnOnce(Request) -> Answer) -> io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(SERVER_TIMEOUT))?;
    client.set_write_timeout(Some(SERVER_TIMEOUT))?;
    let request = receive(&client, MAX_REQUEST_BYTES)?;
    send(&client, &answer(request))
}

pub fn ask(directory: &Path, request: &Request) -> io::Result<Answer> {
    let relay = UnixStream::connect(directory.join(SOCKET))?;
    relay.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    relay.set_write_timeout(Some(CLIENT_TIMEOUT))?;
    send(&relay, request)?;
    receive(&relay, MAX_ANSWER_BYTES)
}

fn send(mut stream: &UnixStream, message: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    stream.write_all(&line)
}

fn receive<T: DeserializeOwned>(stream: &UnixStream, max_bytes: u64) -> io::Result<T> {
    let mut line = Vec::new();
    BufReader::new(stream.take(max_bytes)).read_until(b'\n', &mut line)?;
    Ok(serde_json::from_slice(&line)?)
}
