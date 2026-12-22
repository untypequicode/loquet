//! Le service root de Loquet, démarré à la demande par son socket systemd.

use std::{
    env,
    error::Error,
    io,
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::net::{UnixListener, UnixStream},
    },
    process,
    time::Duration,
};

use loquet::protocol::{self, Request, Response, Status};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::retry_on_intr,
};

/// Un client muet ne doit pas bloquer les suivants.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// Sans demande pendant ce délai, on s'arrête. systemd garde le socket ouvert et
/// nous relance à la demande suivante, même arrivée pendant l'arrêt.
const IDLE_TIMEOUT: Timespec = Timespec {
    tv_sec: 30,
    tv_nsec: 0,
};

fn main() -> Result<(), Box<dyn Error>> {
    let listener = systemd_listener()?;
    while has_client(&listener)? {
        let (stream, _) = listener.accept()?;
        if let Err(error) = answer(&stream) {
            eprintln!("client: {error}");
        }
    }
    Ok(())
}

/// Attend un client. Faux si personne n'est venu avant [`IDLE_TIMEOUT`].
fn has_client(listener: &UnixListener) -> io::Result<bool> {
    let mut listeners = [PollFd::new(listener, PollFlags::IN)];
    let ready = retry_on_intr(|| poll(&mut listeners, Some(&IDLE_TIMEOUT)))?;
    Ok(ready > 0)
}

fn answer(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;

    let response = match protocol::receive(stream) {
        Ok(Request::Status) => Response::Status(Status::default()),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Response::BadRequest,
        Err(error) => return Err(error),
    };
    protocol::send(stream, &response)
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
