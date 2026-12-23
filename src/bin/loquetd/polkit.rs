//! Le mot de passe, demandé par polkit au nom du programme qui appelle.

use std::{fs, io, os::unix::net::UnixStream, process::Command};

use rustix::net::sockopt::socket_peercred;

/// La même action que dans `polkit/`.
const ADD_MEMBER: &str = "io.github.untypequicode.loquet.add-member";

/// Le programme au bout du socket, désigné d'une façon qu'un autre processus ne
/// peut pas reprendre.
pub struct Caller(String);

pub fn caller(stream: &UnixStream) -> io::Result<Caller> {
    let credentials = socket_peercred(stream)?;
    let pid = credentials.pid.as_raw_nonzero();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // Le nom du programme, entre parenthèses, peut contenir des espaces. L'heure
    // de démarrage est le 20e champ après lui.
    let start_time = stat
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unreadable process stat"))?;
    Ok(Caller(format!(
        "{pid},{start_time},{}",
        credentials.uid.as_raw()
    )))
}

impl Caller {
    /// Attend la réponse de la personne. Faux si elle refuse, se trompe, ou si
    /// personne ne peut lui poser la question.
    pub fn may_add_member(&self) -> io::Result<bool> {
        let status = Command::new("pkcheck")
            .args(["--action-id", ADD_MEMBER, "--process", &self.0])
            .arg("--allow-user-interaction")
            .status()?;
        Ok(status.success())
    }
}
