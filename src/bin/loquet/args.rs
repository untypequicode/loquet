//! La ligne de commande, traduite en une [`Command`].

use std::{ffi::OsString, net::IpAddr};

use lexopt::prelude::*;
use loquet::protocol::{Change, Direction, Permission, PortRange, Protocol, Target};

pub enum Command {
    Help,
    Status { json: bool },
    Change(Change),
}

pub enum UsageError {
    MissingCommand,
    MissingArgument,
    UnknownCommand(String),
    UnexpectedArgument(String),
    InvalidAddress(String),
    InvalidPort(String),
}

impl From<lexopt::Error> for UsageError {
    fn from(error: lexopt::Error) -> Self {
        match error {
            lexopt::Error::MissingValue { .. } => Self::MissingArgument,
            lexopt::Error::UnexpectedOption(option) => Self::UnexpectedArgument(option),
            lexopt::Error::UnexpectedArgument(value)
            | lexopt::Error::UnexpectedValue { value, .. } => {
                Self::UnexpectedArgument(value.display().to_string())
            }
            other => Self::UnexpectedArgument(other.to_string()),
        }
    }
}

pub fn parse() -> Result<Command, UsageError> {
    let mut words = Vec::new();
    let mut json = false;
    let mut member = None;

    let mut parser = lexopt::Parser::from_env();
    while let Some(argument) = parser.next()? {
        match argument {
            Short('h') | Long("help") => return Ok(Command::Help),
            Long("json") if words.first().is_some_and(|word| word == "status") => json = true,
            Long("member") if words.first().is_some_and(|word| word == "permission") => {
                member = Some(text(parser.value()?)?);
            }
            Value(value) => words.push(text(value)?),
            _ => return Err(argument.unexpected().into()),
        }
    }

    let mut words = Words(words.into_iter());
    let command = words.0.next().ok_or(UsageError::MissingCommand)?;
    if command == "status" {
        words.end()?;
        return Ok(Command::Status { json });
    }
    if !["group", "member", "device", "permission"].contains(&command.as_str()) {
        return Err(UsageError::UnknownCommand(command));
    }

    let action = words.next()?;
    let change = match (command.as_str(), action.as_str()) {
        ("group", "add") => Change::GroupAdd {
            group: words.next()?,
        },
        ("group", "rename") => Change::GroupRename {
            group: words.next()?,
            new_name: words.next()?,
        },
        ("group", "remove") => Change::GroupRemove {
            group: words.next()?,
        },
        ("member", "add") => Change::MemberAdd {
            group: words.next()?,
            member: words.next()?,
        },
        ("member", "remove") => Change::MemberRemove {
            group: words.next()?,
            member: words.next()?,
        },
        ("device", "add") => Change::DeviceAdd {
            member: words.next()?,
            device: words.next()?,
            addresses: {
                let addresses = words.addresses()?;
                if addresses.is_empty() {
                    return Err(UsageError::MissingArgument);
                }
                addresses
            },
        },
        ("device", "remove") => Change::DeviceRemove {
            member: words.next()?,
            device: words.next()?,
            addresses: words.addresses()?,
        },
        ("permission", "add") => Change::PermissionAdd(words.permission(member)?),
        ("permission", "remove") => Change::PermissionRemove(words.permission(member)?),
        _ => return Err(UsageError::UnknownCommand(format!("{command} {action}"))),
    };
    words.end()?;
    Ok(Command::Change(change))
}

fn text(value: OsString) -> Result<String, UsageError> {
    value
        .into_string()
        .map_err(|value| UsageError::UnexpectedArgument(value.display().to_string()))
}

/// Les arguments qui restent à lire.
struct Words(std::vec::IntoIter<String>);

impl Words {
    fn next(&mut self) -> Result<String, UsageError> {
        self.0.next().ok_or(UsageError::MissingArgument)
    }

    fn end(mut self) -> Result<(), UsageError> {
        match self.0.next() {
            Some(word) => Err(UsageError::UnexpectedArgument(word)),
            None => Ok(()),
        }
    }

    fn addresses(&mut self) -> Result<Vec<IpAddr>, UsageError> {
        self.0
            .by_ref()
            .map(|word| {
                word.parse()
                    .map_err(|_| UsageError::InvalidAddress(word.clone()))
            })
            .collect()
    }

    /// `<groupe> in|out tcp|udp <port>`, ou `<groupe> out all`.
    fn permission(&mut self, member: Option<String>) -> Result<Permission, UsageError> {
        let group = self.next()?;
        let direction = self.next()?;
        let direction = match direction.as_str() {
            "in" => Direction::Incoming,
            "out" => Direction::Outgoing,
            _ => return Err(UsageError::UnexpectedArgument(direction)),
        };
        let protocol = self.next()?;
        let protocol = match protocol.as_str() {
            "all" if direction == Direction::Outgoing && member.is_none() => None,
            "tcp" => Some(Protocol::Tcp),
            "udp" => Some(Protocol::Udp),
            _ => return Err(UsageError::UnexpectedArgument(protocol)),
        };
        let target = match protocol {
            Some(protocol) => Target::Ports(protocol, port_range(self.next()?)?),
            None => Target::All,
        };
        Ok(Permission {
            group,
            member,
            direction,
            target,
        })
    }
}

/// `80` ou `3000-3999`.
fn port_range(word: String) -> Result<PortRange, UsageError> {
    let (from, to) = word.split_once('-').unwrap_or((&word, &word));
    match (from.parse(), to.parse()) {
        (Ok(from), Ok(to)) if 0 < from && from <= to => Ok(PortRange { from, to }),
        _ => Err(UsageError::InvalidPort(word)),
    }
}
