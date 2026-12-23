//! La commande `loquet`, sans droits root : elle demande tout à `loquetd`.

mod agent;
mod args;
mod messages;

use std::{
    io::{self, Write},
    os::unix::net::UnixStream,
    process::ExitCode,
    time::Duration,
};

use loquet::protocol::{
    Access, Change, Connection, Group, Member, Ports, Request, Response, SOCKET_PATH, Status,
};

use agent::Agent;
use args::Command;
use messages::Messages;

const USAGE_ERROR: u8 = 2;

/// Assez pour que `loquetd` démarre et serve d'abord quelques autres clients.
const SERVICE_TIMEOUT: Duration = Duration::from_secs(15);

/// Le temps de taper un mot de passe, et de se tromper.
const PASSWORD_TIMEOUT: Duration = Duration::from_secs(300);

fn main() -> ExitCode {
    let messages = Messages::from_env();

    let result = match args::parse() {
        Ok(Command::Help) => Ok(messages.usage.to_owned()),
        Ok(Command::Status { json }) => fetch_status(messages).map(|status| {
            if json {
                serde_json::to_string(&status).expect("a status is always valid JSON")
            } else {
                describe(&status, messages)
            }
        }),
        Ok(Command::Change(change)) => apply(change, messages),
        Err(error) => {
            if let Some(explanation) = messages.usage_error(&error) {
                eprintln!("{explanation}\n");
            }
            eprintln!("{}", messages.usage);
            return ExitCode::from(USAGE_ERROR);
        }
    };

    let output = match result {
        Ok(output) if output.is_empty() => return ExitCode::SUCCESS,
        Ok(output) => output,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };

    // Pas `println!`, qui panique si le lecteur est parti (`loquet status | head`).
    match writeln!(io::stdout(), "{output}") {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Fait faire le changement. Ce qu'il faut afficher ensuite, souvent rien.
fn apply(change: Change, messages: &Messages) -> Result<String, String> {
    let (_agent, timeout) = match change {
        Change::MemberAdd { .. } => (Agent::start(), PASSWORD_TIMEOUT),
        _ => (None, SERVICE_TIMEOUT),
    };
    match ask(&Request::Change(change), timeout, messages)? {
        Response::Changed { removed } => {
            let reminders: Vec<String> = removed
                .iter()
                .map(|member| messages.reminder(member))
                .collect();
            Ok(reminders.join("\n"))
        }
        Response::Refused(refusal) => Err(messages.refusal(&refusal)),
        Response::Status(_) | Response::BadRequest => Err(messages.version_mismatch.to_owned()),
    }
}

/// L'état donné par `loquetd`, ou l'explication à afficher.
fn fetch_status(messages: &Messages) -> Result<Status, String> {
    match ask(&Request::Status, SERVICE_TIMEOUT, messages)? {
        Response::Status(status) => Ok(status),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

/// La réponse de `loquetd`, ou pourquoi il n'y en a pas.
fn ask(request: &Request, timeout: Duration, messages: &Messages) -> Result<Response, String> {
    exchange(request, timeout).map_err(|error| match error.kind() {
        io::ErrorKind::InvalidData => messages.version_mismatch.to_owned(),
        io::ErrorKind::PermissionDenied => messages.not_allowed.to_owned(),
        _ => format!("{} ({error})", messages.service_unavailable),
    })
}

fn exchange(request: &Request, timeout: Duration) -> io::Result<Response> {
    let stream = UnixStream::connect(SOCKET_PATH)?;
    let mut service = Connection::new(stream, timeout);
    service.send(request)?;
    service.receive()
}

fn describe(status: &Status, messages: &Messages) -> String {
    if status.groups.is_empty() {
        return messages.no_groups.to_owned();
    }
    let groups: Vec<String> = status
        .groups
        .iter()
        .map(|group| describe_group(group, messages))
        .collect();
    groups.join("\n\n")
}

fn describe_group(group: &Group, messages: &Messages) -> String {
    let mut lines = vec![group.name.clone()];
    let state = match (group.permanent, group.active) {
        (true, _) => Some(messages.permanent),
        (false, false) => Some(messages.off),
        (false, true) => None,
    };
    if let Some(state) = state {
        lines[0] += &format!(" ({state})");
    }

    let members = group
        .members
        .iter()
        .flat_map(|member| describe_member(member, messages))
        .collect();
    for (title, details) in [
        (messages.members, members),
        (
            messages.incoming,
            describe_access(&group.incoming, messages),
        ),
        (
            messages.outgoing,
            describe_access(&group.outgoing, messages),
        ),
    ] {
        lines.push(format!("  {title}"));
        if details.is_empty() {
            lines.push(format!("    {}", messages.nothing));
        }
        lines.extend(details.iter().map(|detail| format!("    {detail}")));
    }
    lines.join("\n")
}

fn describe_member(member: &Member, messages: &Messages) -> Vec<String> {
    let devices: Vec<String> = member
        .devices
        .iter()
        .map(|device| format!("{} ({})", device.name, join(&device.addresses)))
        .collect();
    let devices = if devices.is_empty() {
        messages.no_devices.to_owned()
    } else {
        devices.join(", ")
    };
    let mut lines = vec![format!("{}: {devices}", member.name)];
    for (title, ports) in [
        (messages.incoming, &member.incoming),
        (messages.outgoing, &member.outgoing),
    ] {
        let ports = describe_ports(ports);
        if !ports.is_empty() {
            lines.push(format!("  {title}: {}", ports.join(", ")));
        }
    }
    lines
}

fn describe_access(access: &Access, messages: &Messages) -> Vec<String> {
    match access {
        Access::All => vec![messages.everything.to_owned()],
        Access::Only(ports) => describe_ports(ports),
    }
}

fn describe_ports(ports: &Ports) -> Vec<String> {
    [("TCP", &ports.tcp), ("UDP", &ports.udp)]
        .into_iter()
        .filter(|(_, ranges)| !ranges.is_empty())
        .map(|(protocol, ranges)| format!("{protocol} {}", join(ranges)))
        .collect()
}

fn join(items: &[impl ToString]) -> String {
    let items: Vec<String> = items.iter().map(ToString::to_string).collect();
    items.join(", ")
}
