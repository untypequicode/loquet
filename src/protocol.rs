//! Le dialogue entre `loquet` et `loquetd` : une demande puis une réponse, chacune
//! sur une ligne de JSON.

use std::io::{self, BufRead, BufReader, Read, Write};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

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

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Status {
    pub groups: Vec<Group>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
}

pub fn send(mut stream: impl Write, message: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    stream.write_all(&line)
}

pub fn receive<T: DeserializeOwned>(stream: impl Read) -> io::Result<T> {
    let mut line = Vec::new();
    BufReader::new(stream.take(MAX_MESSAGE_BYTES)).read_until(b'\n', &mut line)?;
    Ok(serde_json::from_slice(&line)?)
}
