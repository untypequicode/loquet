//! Lance le serveur d'un partage comme un service systemd du compte : il survit au terminal,
//! et ne revient ni après un arrêt, ni après un redémarrage.
//!
//! Le service ne voit presque rien du système : ni le dossier personnel, ni le bus de la
//! session. Le fichier partagé lui est donné déjà ouvert.

use std::{
    env,
    fs::{self, File},
    io,
    os::{fd::OwnedFd, unix::net::UnixStream},
    process,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use dbus::{
    Message,
    arg::{Append, RefArg, Variant},
    channel::{BusType, Channel},
};
use loquet::protocol::{Connection, OPENINGS_CHANGED_PATH, Response};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::retry_on_intr,
};

use super::server::Job;
use crate::messages::Messages;

const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";

const BUS_TIMEOUT: Duration = Duration::from_secs(10);

/// Le temps de trouver un port et de l'ouvrir.
const STARTS_WITHIN: Duration = Duration::from_secs(60);

const MEMORY: u64 = 256 * 1024 * 1024;

type Property = (&'static str, Variant<Box<dyn RefArg>>);

/// La réponse du serveur, une fois qu'il tourne.
pub fn start(shared: File, job: &Job, messages: &Messages) -> Result<Response, String> {
    let explain = |error: &dyn std::fmt::Display| {
        messages.share_not_started.replace("{}", &error.to_string())
    };
    if forbids_sandbox() {
        return Err(messages.share_has_no_sandbox.to_owned());
    }
    let mut bus = connect().map_err(|error| explain(&error))?;
    let (ours, theirs) = UnixStream::pair().map_err(|error| explain(&error))?;
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    let since = since.unwrap_or_default().as_nanos();
    let unit = format!("loquet-share-{}-{since}.service", process::id());
    let properties = properties(shared, theirs).map_err(|error| explain(&error))?;
    let auxiliary: Vec<(String, Vec<Property>)> = Vec::new();
    call(
        &mut bus,
        "StartTransientUnit",
        (unit.as_str(), "fail", properties, auxiliary),
    )
    .map_err(|error| explain(&error))?;

    let mut server = Connection::new(ours, STARTS_WITHIN);
    server.send(job).map_err(|error| explain(&error))?;
    let deadline = Instant::now() + STARTS_WITHIN;
    while !is_readable(server.stream()).map_err(|error| explain(&error))? {
        // systemd garde le socket : seul lui peut dire que le serveur ne répondra pas.
        if call(&mut bus, "GetUnit", (unit.as_str(),)).is_err() || Instant::now() > deadline {
            return Err(explain(&format!("journalctl --user -u {unit}")));
        }
    }
    server.receive().map_err(|error| explain(&error))
}

/// Ubuntu ne laisse que quelques programmes créer un espace de comptes, et le systemd du compte n'en
/// fait pas partie. Mieux vaut aucun partage qu'un partage sans bac à sable.
fn forbids_sandbox() -> bool {
    fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|setting| setting.trim() != "0")
}

fn is_readable(stream: &UnixStream) -> io::Result<bool> {
    let mut waited = [PollFd::new(stream, PollFlags::IN)];
    let while_starting = Timespec {
        tv_sec: 0,
        tv_nsec: 300_000_000,
    };
    Ok(retry_on_intr(|| poll(&mut waited, Some(&while_starting)))? > 0)
}

/// Le systemd du compte. Sans variable, comme après `su`, il est à sa place habituelle s'il
/// tourne.
fn connect() -> Result<Channel, dbus::Error> {
    if env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
        return Channel::get_private(BusType::Session);
    }
    let account = rustix::process::getuid().as_raw();
    let mut bus = Channel::open_private(&format!("unix:path=/run/user/{account}/bus"))?;
    bus.register()?;
    Ok(bus)
}

fn call(
    bus: &mut Channel,
    method: &str,
    arguments: impl dbus::arg::AppendAll,
) -> Result<Message, dbus::Error> {
    let call = Message::call_with_args(SYSTEMD, MANAGER_PATH, MANAGER, method, arguments);
    bus.send_with_reply_and_block(call, BUS_TIMEOUT)
}

fn value(value: impl RefArg + Append + 'static) -> Variant<Box<dyn RefArg>> {
    Variant(Box::new(value))
}

fn text(text: &str) -> Variant<Box<dyn RefArg>> {
    value(text.to_owned())
}

fn texts(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

fn properties(shared: File, answers: UnixStream) -> io::Result<Vec<Property>> {
    let program = env::current_exe()?;
    let program = program.to_str().ok_or(io::ErrorKind::InvalidData)?;
    // Le programme, ses arguments, et si son échec est à ignorer.
    let command = |argument: &str| {
        let arguments = texts(&[program, argument]);
        value(vec![(program.to_owned(), arguments, false)])
    };
    // Vrai : seulement ce qui suit est permis.
    let only = |allowed: &[&str]| value((true, texts(allowed)));

    // Rien du système, sauf de quoi exécuter le programme et parler à `loquetd` et à systemd.
    let runtime = env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| {
        let account = rustix::process::getuid().as_raw();
        format!("/run/user/{account}")
    });
    let service = OPENINGS_CHANGED_PATH
        .rsplit_once('/')
        .map_or("", |(dir, _)| dir);
    // Sous NixOS, le programme a besoin de ses bibliothèques. Ailleurs, il est complet.
    let store = "/nix/store";
    let whole = if program.starts_with(store) {
        store
    } else {
        program
    };
    let visible = [
        whole.to_owned(),
        service.to_owned(),
        format!("{runtime}/systemd/notify"),
    ];
    const RECURSIVE: u64 = 1 << 14;
    let visible: Vec<(String, String, bool, u64)> = visible
        .into_iter()
        .map(|path| (path.clone(), path, false, RECURSIVE))
        .collect();

    Ok(vec![
        ("Description", text("Partage de Loquet")),
        // Il est prêt une fois son port ouvert.
        ("Type", text("notify")),
        ("NotifyAccess", text("main")),
        ("CollectMode", text("inactive-or-failed")),
        ("ExecStart", command(super::SERVER)),
        // Même s'il plante. Le port reste pris jusque-là.
        ("ExecStopPost", command(super::ENDED)),
        ("FileDescriptorStoreMax", value(64u32)),
        ("TimeoutStartUSec", value(STARTS_WITHIN.as_micros() as u64)),
        ("StandardInputFileDescriptor", value(OwnedFd::from(shared))),
        (
            "StandardOutputFileDescriptor",
            value(OwnedFd::from(answers)),
        ),
        ("StandardError", text("journal")),
        // Sans effet sur la sortie donnée plus haut, mais systemd y enverrait aussi les erreurs
        // si les deux avaient la même valeur.
        ("StandardOutput", text("null")),
        ("WorkingDirectory", text("/")),
        (
            "TemporaryFileSystem",
            value(vec![("/".to_owned(), "ro".to_owned())]),
        ),
        ("BindReadOnlyPaths", value(visible)),
        ("MemoryMax", value(MEMORY)),
        ("MemorySwapMax", value(0u64)),
        ("TasksMax", value(128u64)),
        ("LimitNOFILE", value(1024u64)),
        ("LimitCORE", value(0u64)),
        ("UMask", value(0o077u32)),
        ("LockPersonality", value(true)),
        ("MemoryDenyWriteExecute", value(true)),
        ("NoNewPrivileges", value(true)),
        // Pas `RestrictSUIDSGID`, qui interdit `openat2` : c'est lui qui garde le serveur dans
        // le dossier partagé.
        ("PrivateDevices", value(true)),
        ("PrivateUsers", value(true)),
        ("ProtectClock", value(true)),
        ("ProtectControlGroups", value(true)),
        ("ProtectHostname", value(true)),
        ("ProtectKernelLogs", value(true)),
        ("ProtectKernelModules", value(true)),
        ("ProtectKernelTunables", value(true)),
        ("ProtectProc", text("invisible")),
        ("ProcSubset", text("pid")),
        (
            "RestrictAddressFamilies",
            only(&["AF_UNIX", "AF_INET", "AF_INET6"]),
        ),
        // Aucun.
        ("RestrictNamespaces", value(0u64)),
        ("RestrictRealtime", value(true)),
        ("SystemCallArchitectures", value(texts(&["native"]))),
        ("SystemCallFilter", only(&["@system-service"])),
    ])
}
