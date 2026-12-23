//! Le service root de Loquet, démarré à la demande par son socket systemd.

mod polkit;
mod store;

use std::{
    env,
    error::Error,
    ffi::OsString,
    fs, io,
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::net::UnixListener,
    },
    path::{Path, PathBuf},
    process,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use loquet::protocol::{Change, Connection, Group, Refusal, Request, Response, Status};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::retry_on_intr,
};

use store::Store;

/// Un client muet ou trop lent ne doit pas bloquer les suivants.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

/// Sans demande pendant ce délai, on s'arrête. systemd garde le socket ouvert et
/// nous relance à la demande suivante, même arrivée pendant l'arrêt.
const IDLE_TIMEOUT: Timespec = Timespec {
    tv_sec: 30,
    tv_nsec: 0,
};

/// Chacune occupe un fil et un `pkcheck` tant que la personne n'a pas répondu.
const MAX_PENDING_PASSWORDS: usize = 4;

struct Service {
    /// Les groupes de NixOS, qui ne changent pas pendant l'exécution.
    permanent: Vec<Group>,
    store: Mutex<Store>,
    store_file: PathBuf,
    pending_passwords: AtomicUsize,
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let [permanent_file, store_file] = arguments.as_slice() else {
        return Err("usage: loquetd <permanent groups file> <restricted groups file>".into());
    };
    let permanent = permanent_groups(permanent_file.as_ref())
        .map_err(|error| format!("{}: {error}", permanent_file.display()))?;
    let store = Store::load(store_file.as_ref())
        .map_err(|error| format!("{}: {error}", store_file.display()))?;
    let service = Arc::new(Service {
        permanent,
        store: Mutex::new(store),
        store_file: store_file.into(),
        pending_passwords: AtomicUsize::new(0),
    });

    let listener = systemd_listener()?;
    loop {
        if has_client(&listener)? {
            let (stream, _) = listener.accept()?;
            report(answer(&service, Connection::new(stream, CLIENT_TIMEOUT)));
        } else if service.pending_passwords.load(Ordering::SeqCst) == 0 {
            return Ok(());
        }
    }
}

fn report(result: io::Result<()>) {
    if let Err(error) = result {
        eprintln!("client: {error}");
    }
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

fn answer(service: &Arc<Service>, mut client: Connection) -> io::Result<()> {
    let response = match client.receive() {
        Ok(Request::Status) => service.status(),
        // Ajouter un membre attend une personne : sans bloquer les autres clients.
        Ok(Request::Change(change @ Change::MemberAdd { .. })) => {
            return add_member(service, client, change);
        }
        Ok(Request::Change(change)) => service.change(&change, None),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Response::BadRequest,
        Err(error) => return Err(error),
    };
    client.send(&response)
}

fn add_member(service: &Arc<Service>, mut client: Connection, change: Change) -> io::Result<()> {
    let Change::MemberAdd { group, .. } = &change else {
        unreachable!("only called for a new member")
    };
    let group = group.clone();
    // Inutile de demander le mot de passe pour un changement impossible.
    let (possible, group_id) = {
        let store = service.store();
        let possible = store.clone().apply(&change, &service.permanent);
        (possible, store.group_id(&group))
    };
    if let Err(refusal) = possible {
        return client.send(&Response::Refused(refusal));
    }
    if service.pending_passwords.load(Ordering::SeqCst) >= MAX_PENDING_PASSWORDS {
        return client.send(&Response::Refused(Refusal::Busy));
    }
    let caller = polkit::caller(client.stream())?;

    service.pending_passwords.fetch_add(1, Ordering::SeqCst);
    let service = Arc::clone(service);
    thread::spawn(move || {
        let response = match caller.may_add_member(client.stream()) {
            // Le mot de passe valait pour le groupe d'alors, pas pour un autre
            // créé depuis sous le même nom.
            Ok(true) => service.change(&change, group_id.map(|id| (group.as_str(), id))),
            Ok(false) => Response::Refused(Refusal::NotAuthorized),
            Err(error) => {
                eprintln!("pkcheck: {error}");
                Response::Refused(Refusal::NotAuthorized)
            }
        };
        client.restart_timeout(CLIENT_TIMEOUT);
        report(client.send(&response));
        service.pending_passwords.fetch_sub(1, Ordering::SeqCst);
    });
    Ok(())
}

impl Service {
    fn store(&self) -> MutexGuard<'_, Store> {
        // Le magasin n'est remplacé qu'entier : il reste juste après une panique.
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn status(&self) -> Response {
        let mut groups = self.permanent.clone();
        groups.extend(self.store().groups());
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        Response::Status(Status { groups })
    }

    /// Tout ou rien : la mémoire ne change que si le disque a changé.
    ///
    /// `expected` : le nom et le numéro d'un groupe qui doit être encore le même.
    fn change(&self, change: &Change, expected: Option<(&str, u64)>) -> Response {
        let mut store = self.store();
        if let Some((name, id)) = expected
            && store.group_id(name) != Some(id)
        {
            return Response::Refused(Refusal::GroupReplaced(name.to_owned()));
        }
        let mut changed = store.clone();
        let removed = match changed.apply(change, &self.permanent) {
            Ok(removed) => removed,
            Err(refusal) => return Response::Refused(refusal),
        };
        if let Err(error) = changed.save(&self.store_file) {
            eprintln!("{}: {error}", self.store_file.display());
            return Response::Refused(Refusal::SaveFailed(error.to_string()));
        }
        *store = changed;
        Response::Changed { removed }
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
