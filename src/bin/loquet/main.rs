//! La commande `loquet`, sans droits root : elle demande tout à `loquetd`.

mod messages;

use std::{
    ffi::OsString,
    io::{self, Write},
    os::unix::net::UnixStream,
    process::ExitCode,
    time::Duration,
};

use lexopt::prelude::*;
use loquet::protocol::{Access, Connection, Group, Member, Request, Response, SOCKET_PATH, Status};

use messages::Messages;

const USAGE_ERROR: u8 = 2;

/// Assez pour que `loquetd` démarre et serve d'abord quelques autres clients.
const SERVICE_TIMEOUT: Duration = Duration::from_secs(15);

enum Command {
    Help,
    Status { json: bool },
}

enum UsageError {
    MissingCommand,
    UnknownCommand(OsString),
    UnexpectedArgument(String),
}

impl From<lexopt::Error> for UsageError {
    fn from(error: lexopt::Error) -> Self {
        Self::UnexpectedArgument(match error {
            lexopt::Error::UnexpectedOption(option) => option,
            lexopt::Error::UnexpectedArgument(value)
            | lexopt::Error::UnexpectedValue { value, .. } => value.display().to_string(),
            other => other.to_string(),
        })
    }
}

fn main() -> ExitCode {
    let messages = Messages::from_env();

    let output = match parse_args() {
        Ok(Command::Help) => messages.usage.to_owned(),
        Ok(Command::Status { json }) => match fetch_status(messages) {
            Ok(status) if json => {
                serde_json::to_string(&status).expect("a status is always valid JSON")
            }
            Ok(status) => describe(&status, messages),
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::FAILURE;
            }
        },
        Err(error) => {
            match error {
                UsageError::MissingCommand => {}
                UsageError::UnknownCommand(name) => {
                    eprintln!("{}{}\n", messages.unknown_command, name.display());
                }
                UsageError::UnexpectedArgument(argument) => {
                    eprintln!("{}{argument}\n", messages.unexpected_argument);
                }
            }
            eprintln!("{}", messages.usage);
            return ExitCode::from(USAGE_ERROR);
        }
    };

    // Pas `println!`, qui panique si le lecteur est parti (`loquet status | head`).
    match writeln!(io::stdout(), "{output}") {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn parse_args() -> Result<Command, UsageError> {
    let mut parser = lexopt::Parser::from_env();
    match parser.next()? {
        None => Err(UsageError::MissingCommand),
        Some(Short('h') | Long("help")) => Ok(Command::Help),
        Some(Value(name)) if name == "status" => {
            let mut json = false;
            while let Some(argument) = parser.next()? {
                match argument {
                    Long("json") => json = true,
                    Short('h') | Long("help") => return Ok(Command::Help),
                    _ => return Err(argument.unexpected().into()),
                }
            }
            Ok(Command::Status { json })
        }
        Some(Value(name)) => Err(UsageError::UnknownCommand(name)),
        Some(argument) => Err(argument.unexpected().into()),
    }
}

/// L'état donné par `loquetd`, ou l'explication à afficher.
fn fetch_status(messages: &Messages) -> Result<Status, String> {
    match ask(&Request::Status) {
        Ok(Response::Status(status)) => Ok(status),
        Ok(Response::BadRequest) => Err(messages.version_mismatch.to_owned()),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            Err(messages.version_mismatch.to_owned())
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            Err(messages.not_allowed.to_owned())
        }
        Err(error) => Err(format!("{} ({error})", messages.service_unavailable)),
    }
}

fn ask(request: &Request) -> io::Result<Response> {
    let stream = UnixStream::connect(SOCKET_PATH)?;
    let mut service = Connection::new(stream, SERVICE_TIMEOUT);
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
    if group.permanent {
        lines[0] += &format!(" ({})", messages.permanent);
    }

    let members = group.members.iter().map(describe_member).collect();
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

fn describe_member(member: &Member) -> String {
    let devices: Vec<String> = member
        .devices
        .iter()
        .map(|device| format!("{} ({})", device.name, join(&device.addresses)))
        .collect();
    format!("{}: {}", member.name, devices.join(", "))
}

fn describe_access(access: &Access, messages: &Messages) -> Vec<String> {
    match access {
        Access::All => vec![messages.everything.to_owned()],
        Access::Only(ports) => [("TCP", &ports.tcp), ("UDP", &ports.udp)]
            .into_iter()
            .filter(|(_, ranges)| !ranges.is_empty())
            .map(|(protocol, ranges)| format!("{protocol} {}", join(ranges)))
            .collect(),
    }
}

fn join(items: &[impl ToString]) -> String {
    let items: Vec<String> = items.iter().map(ToString::to_string).collect();
    items.join(", ")
}
