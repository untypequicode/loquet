//! Le mot de passe, demandé par polkit au nom du programme qui appelle.

use std::{fs, io, os::unix::net::UnixStream, process::Command};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::retry_on_intr,
};

use rustix::net::sockopt::socket_peercred;

/// Ce que polkit annonce en demandant le mot de passe. Les mêmes actions que dans
/// `polkit/`.
#[derive(Clone, Copy)]
pub enum Action {
    AddMember,
    LiftLockdown,
    OpenSensitive,
    UnmarkSensitive,
}

impl Action {
    fn id(self) -> &'static str {
        match self {
            Self::AddMember => "io.github.untypequicode.loquet.add-member",
            Self::LiftLockdown => "io.github.untypequicode.loquet.lift-lockdown",
            Self::OpenSensitive => "io.github.untypequicode.loquet.open-sensitive",
            Self::UnmarkSensitive => "io.github.untypequicode.loquet.unmark-sensitive",
        }
    }
}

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
    /// Attend la réponse de la personne. Faux si elle refuse, se trompe, si
    /// personne ne peut lui poser la question, ou si `client` abandonne.
    pub fn may(&self, action: Action, client: &UnixStream) -> io::Result<bool> {
        let mut check = Command::new("pkcheck")
            .args(["--action-id", action.id(), "--process", &self.0])
            .arg("--allow-user-interaction")
            .spawn()?;
        loop {
            let exited = check.try_wait()?;
            // Après sa demande, le client n'envoie plus rien : de quoi lire veut
            // dire qu'il est parti, et une autorisation tardive ne vaut plus.
            if has_hung_up(client)? {
                check.kill()?;
                check.wait()?;
                return Ok(false);
            }
            if let Some(status) = exited {
                return Ok(status.success());
            }
        }
    }
}

/// Attend un court instant que le client s'en aille.
fn has_hung_up(client: &UnixStream) -> io::Result<bool> {
    const PAUSE: Timespec = Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000,
    };
    let mut streams = [PollFd::new(client, PollFlags::IN)];
    Ok(retry_on_intr(|| poll(&mut streams, Some(&PAUSE)))? > 0)
}
