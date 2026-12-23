//! Le dialogue entre `loquet` et `loquetd` : une demande puis une réponse, chacune
//! sur une ligne de JSON.

use std::{
    fmt,
    io::{self, BufRead, BufReader, Read, Write},
    net::IpAddr,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Le même chemin que dans le module NixOS.
pub const SOCKET_PATH: &str = "/run/loquet/loquetd.sock";

/// Au-delà, le message est refusé : `loquetd` tourne en root et ne doit pas
/// pouvoir être saturé.
const MAX_MESSAGE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Status,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    /// Demande illisible, par exemple après une mise à jour d'un seul des deux
    /// programmes.
    BadRequest,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Status {
    pub groups: Vec<Group>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    /// Déclaré dans NixOS, et actif dès le démarrage.
    pub permanent: bool,
    pub members: Vec<Member>,
    pub incoming: Access,
    pub outgoing: Access,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub devices: Vec<Device>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

/// Ce que les autorisations laissent passer dans un sens.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    All,
    Only(Ports),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Ports {
    pub tcp: Vec<PortRange>,
    pub udp: Vec<PortRange>,
}

/// Les deux bornes sont comprises. Un port seul est une plage d'un port.
#[derive(Debug, Serialize, Deserialize)]
pub struct PortRange {
    pub from: u16,
    pub to: u16,
}

impl fmt::Display for PortRange {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        if self.from == self.to {
            write!(formatter, "{}", self.from)
        } else {
            write!(formatter, "{}-{}", self.from, self.to)
        }
    }
}

/// Un échange qui doit finir avant une échéance, quel que soit le rythme de l'autre.
pub struct Connection {
    stream: UnixStream,
    deadline: Instant,
}

impl Connection {
    pub fn new(stream: UnixStream, timeout: Duration) -> Self {
        Self {
            stream,
            deadline: Instant::now() + timeout,
        }
    }

    pub fn send(&mut self, message: &impl Serialize) -> io::Result<()> {
        let mut line = serde_json::to_vec(message)?;
        line.push(b'\n');
        self.write_all(&line)
    }

    /// Un message illisible, coupé ou trop long donne [`io::ErrorKind::InvalidData`].
    pub fn receive<T: DeserializeOwned>(&mut self) -> io::Result<T> {
        let mut line = Vec::new();
        BufReader::new(self.take(MAX_MESSAGE_BYTES)).read_until(b'\n', &mut line)?;
        if line.last() != Some(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete message",
            ));
        }
        serde_json::from_slice(&line)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn time_left(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.time_left()?))?;
        self.stream.read(buffer)
    }
}

impl Write for Connection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.time_left()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
