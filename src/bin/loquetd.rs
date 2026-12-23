//! Le service root de Loquet, démarré à la demande par son socket systemd.

use std::{
    env,
    error::Error,
    fs, io,
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::net::UnixListener,
    },
    path::Path,
    process,
    time::Duration,
};

use loquet::protocol::{Connection, Group, Request, Response, Status};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::retry_on_intr,
};

/// Un client muet ou trop lent ne doit pas bloquer les suivants.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

/// Sans demande pendant ce délai, on s'arrête. systemd garde le socket ouvert et
/// nous relance à la demande suivante, même arrivée pendant l'arrêt.
const IDLE_TIMEOUT: Timespec = Timespec {
    tv_sec: 30,
    tv_nsec: 0,
};

fn main() -> Result<(), Box<dyn Error>> {
    let groups_file = env::args_os()
        .nth(1)
        .ok_or("usage: loquetd <permanent groups file>")?;
    let groups = permanent_groups(groups_file.as_ref())
        .map_err(|error| format!("{}: {error}", groups_file.display()))?;
    // La seule réponse possible pour l'instant : rien ne change pendant l'exécution.
    let status_response = Response::Status(Status { groups });

    let listener = systemd_listener()?;
    while has_client(&listener)? {
        let (stream, _) = listener.accept()?;
        if let Err(error) = answer(Connection::new(stream, CLIENT_TIMEOUT), &status_response) {
            eprintln!("client: {error}");
        }
    }
    Ok(())
}

/// Les groupes déclarés dans NixOS, écrits par son module.
fn permanent_groups(path: &Path) -> io::Result<Vec<Group>> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

/// Attend un client. Faux si personne n'est venu avant [`IDLE_TIMEOUT`].
fn has_client(listener: &UnixListener) -> io::Result<bool> {
    let mut listeners = [PollFd::new(listener, PollFlags::IN)];
    let ready = retry_on_intr(|| poll(&mut listeners, Some(&IDLE_TIMEOUT)))?;
    Ok(ready > 0)
}

fn answer(mut client: Connection, status_response: &Response) -> io::Result<()> {
    match client.receive() {
        Ok(Request::Status) => client.send(status_response),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            client.send(&Response::BadRequest)
        }
        Err(error) => Err(error),
    }
}

/// Le socket que systemd a ouvert pour nous (voir `sd_listen_fds(3)`).
fn systemd_listener() -> Result<UnixListener, Box<dyn Error>> {
    const FIRST_FD: i32 = 3;

    let is_for_us = env::var("LISTEN_PID").is_ok_and(|pid| pid == process::id().to_string());
    if !is_for_us || env::var("LISTEN_FDS").as_deref() != Ok("1") {
        return Err("loquetd must be started by its systemd socket".into());
    }
    // SAFETY: systemd nous donne ce descripteur, et rien d'autre ne l'utilise.
    let fd = unsafe { OwnedFd::from_raw_fd(FIRST_FD) };
    Ok(UnixListener::from(fd))
}
