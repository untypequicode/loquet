//! La ligne de commande, traduite en une [`Command`].

use std::{ffi::OsString, net::IpAddr};

use lexopt::prelude::*;
use loquet::{
    check::Question,
    protocol::{
        Change, Direction, Exclusion, Lasting, LinkKind, MAX_SECONDS, Permission, PortRange,
        Protocol, Reach, Request, Scope, Target,
    },
};
use loquet_control::{DEFAULT_LIFETIME, MAX_LIFETIME};

use crate::share;

/// Ce qu'ajoute une prolongation sans durée, dont celle de la notification.
pub const DEFAULT_EXTENSION: u64 = 30 * 60;

pub enum Command {
    Help,
    Version,
    /// Lancé par systemd, donc absent de l'aide.
    Notify,
    /// Aussi. `terminal` : la commande qui ouvre un terminal.
    Tray {
        terminal: Vec<String>,
    },
    Status {
        json: bool,
    },
    Services,
    Check {
        question: Question,
        json: bool,
    },
    ExportNix {
        group: String,
    },
    Change(Change),
    Open {
        group: String,
        scope: Scope,
        lasting: Lasting,
    },
    Extend {
        group: String,
        scope: Scope,
        seconds: u64,
    },
    Close {
        group: String,
        scope: Scope,
    },
    Lockdown {
        lift: bool,
    },
    Import {
        file: String,
        /// Le nom du lien, sinon tiré de celui du fichier.
        name: Option<String>,
    },
    Links,
    LinkRemove {
        link: String,
        force: bool,
    },
    VpnOn {
        link: String,
    },
    VpnOff,
    VpnList {
        json: bool,
    },
    RelayInvite(Request),
    /// Pour un téléphone, ou tout ce qui a WireGuard sans Loquet.
    RelayPhone {
        member: String,
        group: Option<String>,
        relay: Option<String>,
    },
    /// Pour un téléphone que le serveur d'un lien connaît déjà.
    Phone {
        member: String,
        file: String,
        group: Option<String>,
        device: Option<String>,
    },
    RelayJoin {
        /// Demandé ensuite s'il manque : les autres comptes voient les arguments.
        code: Option<String>,
        link: Option<String>,
        member: Option<String>,
        group: Option<String>,
    },
    RelayCancel {
        member: String,
    },
    Relays,
    Share {
        path: String,
        with: With,
        seconds: u64,
    },
    Shares {
        json: bool,
    },
    /// Un numéro, un nom ou un chemin. Inutile s'il n'y a qu'un partage.
    ShareStop {
        which: Option<String>,
    },
    ShareExtend {
        which: Option<String>,
        seconds: u64,
    },
    /// Lancés par systemd, comme [`Self::Notify`].
    ShareServer,
    ShareEnded,
    MemberPage,
}

/// Avec qui partager, tel qu'on l'écrit.
pub enum With {
    /// Un membre, un groupe ou Mes PC.
    Name(String),
    Member(String),
    Group(String),
}

pub enum UsageError {
    MissingCommand,
    MissingArgument,
    UnknownCommand(String),
    UnexpectedArgument(String),
    InvalidAddress(String),
    InvalidPort(String),
    InvalidDuration(String),
    /// Un chemin à partager, sans dire avec qui.
    ShareWithWhom,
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
    let mut lift = false;
    let mut member = None;
    let mut lasting = None;
    let mut name = None;
    let (mut group, mut relay) = (None, None);
    let mut force = false;
    let mut except = Vec::new();
    let mut with = None;

    let mut parser = lexopt::Parser::from_env();
    while let Some(argument) = parser.next()? {
        let command = words.first().map(String::as_str);
        match argument {
            Short('h') | Long("help") => return Ok(Command::Help),
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("json") if matches!(command, Some("status" | "check" | "vpn" | "share")) => {
                json = true
            }
            Long("force") if command == Some("link") => force = true,
            Long("lift") if command == Some("lockdown") => lift = true,
            Long("for")
                if matches!(command, Some("open" | "extend" | "relay" | "share"))
                    && lasting.is_none() =>
            {
                lasting = Some(Lasting::Seconds(duration(text(parser.value()?)?)?));
            }
            Long("until-reboot") if command == Some("open") && lasting.is_none() => {
                lasting = Some(Lasting::UntilReboot);
            }
            Long("member")
                if matches!(
                    command,
                    Some("permission" | "open" | "extend" | "close" | "relay" | "share")
                ) =>
            {
                member = Some(text(parser.value()?)?);
            }
            Long("group") if matches!(command, Some("relay" | "share" | "phone")) => {
                group = Some(text(parser.value()?)?);
            }
            Long("with") if command == Some("share") => with = Some(text(parser.value()?)?),
            Long("relay") if command == Some("relay") => relay = Some(text(parser.value()?)?),
            Long("name") if matches!(command, Some("import" | "relay" | "phone")) => {
                name = Some(text(parser.value()?)?)
            }
            Long("except") if matches!(command, Some("permission" | "service")) => {
                except.push(exclusion(text(parser.value()?)?));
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
    if command == "check" {
        let question = words.question()?;
        words.end()?;
        return Ok(Command::Check { question, json });
    }
    if command == "export-nix" {
        let group = words.next()?;
        words.end()?;
        return Ok(Command::ExportNix { group });
    }
    if command == "share" {
        let with = [
            with.map(With::Name),
            member.map(With::Member),
            group.map(With::Group),
        ];
        let seconds = match lasting {
            Some(Lasting::Seconds(seconds)) => Some(seconds),
            _ => None,
        };
        return words.share(with, seconds, json);
    }
    if [share::SERVER, share::ENDED].contains(&command.as_str()) {
        words.end()?;
        return Ok(if command == share::SERVER {
            Command::ShareServer
        } else {
            Command::ShareEnded
        });
    }
    if command == share::MEMBER_PAGE {
        words.end()?;
        return Ok(Command::MemberPage);
    }
    if command == "notify" {
        words.end()?;
        return Ok(Command::Notify);
    }
    if command == "tray" {
        let terminal: Vec<String> = words.0.collect();
        if terminal.is_empty() {
            return Err(UsageError::MissingArgument);
        }
        return Ok(Command::Tray { terminal });
    }
    if command == "lockdown" {
        words.end()?;
        return Ok(Command::Lockdown { lift });
    }
    if command == "import" {
        let file = words.next()?;
        words.end()?;
        return Ok(Command::Import { file, name });
    }
    if command == "phone" {
        let (member, file) = (words.next()?, words.next()?);
        words.end()?;
        return Ok(Command::Phone {
            member,
            file,
            group,
            device: name,
        });
    }
    if command == "vpn" {
        let action = words.0.next();
        if json && !matches!(action.as_deref(), None | Some("list")) {
            return Err(UsageError::UnexpectedArgument("--json".to_owned()));
        }
        let command = match action.as_deref() {
            None | Some("list") => Command::VpnList { json },
            Some("on") => Command::VpnOn {
                link: words.next()?,
            },
            Some("off") => Command::VpnOff,
            Some(other) => return Err(UsageError::UnknownCommand(format!("vpn {other}"))),
        };
        words.end()?;
        return Ok(command);
    }
    if command == "relay" {
        let action = words.next()?;
        let is_misplaced = match action.as_str() {
            "invite" => name.is_some() || member.is_some(),
            "join" => relay.is_some() || lasting.is_some(),
            "phone" => name.is_some() || member.is_some() || lasting.is_some(),
            _ => [&name, &member, &group, &relay].iter().any(|o| o.is_some()) || lasting.is_some(),
        };
        if is_misplaced {
            return Err(UsageError::UnexpectedArgument(action));
        }
        let parsed = match action.as_str() {
            "invite" => Command::RelayInvite(Request::RelayInvite {
                member: words.next()?,
                group,
                relay,
                seconds: match lasting {
                    Some(Lasting::Seconds(seconds)) => lifetime(seconds)?,
                    _ => DEFAULT_LIFETIME,
                },
                phone: None,
            }),
            "phone" => Command::RelayPhone {
                member: words.next()?,
                group,
                relay,
            },
            "join" => Command::RelayJoin {
                code: words.0.next(),
                link: name,
                member,
                group,
            },
            "cancel" => Command::RelayCancel {
                member: words.next()?,
            },
            "list" => Command::Relays,
            _ => return Err(UsageError::UnknownCommand(format!("relay {action}"))),
        };
        words.end()?;
        return Ok(parsed);
    }
    if ["open", "extend", "close"].contains(&command.as_str()) {
        let group = words.next()?;
        let permission = if words.0.as_slice().is_empty() {
            None
        } else {
            Some(words.reach()?)
        };
        words.end()?;
        let scope = Scope { member, permission };
        return Ok(match command.as_str() {
            "open" => Command::Open {
                group,
                scope,
                lasting: lasting.unwrap_or(Lasting::Default),
            },
            "extend" => Command::Extend {
                group,
                scope,
                seconds: match lasting {
                    Some(Lasting::Seconds(seconds)) => seconds,
                    _ => DEFAULT_EXTENSION,
                },
            },
            _ => Command::Close { group, scope },
        });
    }
    if !["group", "member", "device", "permission", "service", "link"].contains(&command.as_str()) {
        return Err(UsageError::UnknownCommand(command));
    }

    let action = words.next()?;
    let takes_except = matches!(
        (command.as_str(), action.as_str()),
        ("permission", _) | ("service", "add")
    );
    if !except.is_empty() && !takes_except {
        return Err(UsageError::UnexpectedArgument("--except".to_owned()));
    }
    if command == "service" && action == "list" {
        words.end()?;
        return Ok(Command::Services);
    }
    if (command.as_str(), action.as_str()) == ("link", "list") {
        words.end()?;
        return Ok(Command::Links);
    }
    if (command.as_str(), action.as_str()) == ("link", "remove") {
        let link = words.next()?;
        words.end()?;
        return Ok(Command::LinkRemove { link, force });
    }
    let change = match (command.as_str(), action.as_str()) {
        ("group", "add") => Change::GroupAdd {
            group: words.next()?,
        },
        ("group", "rename") => Change::GroupRename {
            group: words.next()?,
            new_name: words.next()?,
        },
        ("group", "link") => Change::GroupLink {
            group: words.next()?,
            link: words.next()?,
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
        ("member", "primary") => Change::MemberPrimary {
            member: words.next()?,
            device: words.next()?,
        },
        ("device", "add") => Change::DeviceAdd {
            member: words.next()?,
            device: words.next()?,
            addresses: {
                let addresses = addresses(words.0.by_ref())?;
                if addresses.is_empty() {
                    return Err(UsageError::MissingArgument);
                }
                addresses
            },
        },
        ("device", "remove") => Change::DeviceRemove {
            member: words.next()?,
            device: words.next()?,
            addresses: addresses(words.0.by_ref())?,
        },
        ("device", "rename") => Change::DeviceRename {
            member: words.next()?,
            device: words.next()?,
            new_name: words.next()?,
        },
        ("device", "attach") => Change::DeviceAttach {
            member: words.next()?,
            device: words.next()?,
            shared: words.next()?,
        },
        ("device", "detach") => Change::DeviceDetach {
            member: words.next()?,
            device: words.next()?,
        },
        ("device", "prefer") => Change::DevicePrefer {
            member: words.next()?,
            device: words.next()?,
            link: match words.next()?.as_str() {
                "wireguard" => LinkKind::Wireguard,
                "tailscale" => LinkKind::Tailscale,
                other => return Err(UsageError::UnexpectedArgument(other.to_owned())),
            },
        },
        ("permission", "add") => Change::PermissionAdd(words.permission(member, except)?),
        ("permission", "remove") => Change::PermissionRemove(words.permission(member, except)?),
        ("service", "add") => Change::ServiceAdd {
            service: words.next()?,
            ports: {
                let ports = words.ports()?;
                if ports.is_empty() {
                    return Err(UsageError::MissingArgument);
                }
                ports
            },
            except,
        },
        ("service", "remove") => Change::ServiceRemove {
            service: words.next()?,
            ports: words.ports()?,
        },
        ("service", "mark" | "unmark") => Change::ServiceMark {
            service: words.next()?,
            sensitive: action == "mark",
        },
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

    /// `<chemin> --with <qui>`, `list`, `stop` ou `extend`. Un fichier qui a un de ces noms se
    /// partage quand même : `--with` ne va qu'avec un chemin.
    fn share(
        mut self,
        with: [Option<With>; 3],
        seconds: Option<u64>,
        json: bool,
    ) -> Result<Command, UsageError> {
        let first = self.next()?;
        let unexpected = |option: &str| Err(UsageError::UnexpectedArgument(option.to_owned()));
        let mut with = with.into_iter().flatten();
        if let Some(chosen) = with.next() {
            if with.next().is_some() {
                return unexpected("--with --member --group");
            }
            self.end()?;
            if json {
                return unexpected("--json");
            }
            return Ok(Command::Share {
                path: first,
                with: chosen,
                seconds: seconds.unwrap_or(share::DEFAULT_SECONDS),
            });
        }
        if json && first != "list" {
            return unexpected("--json");
        }
        if seconds.is_some() && first != "extend" && ["list", "stop"].contains(&first.as_str()) {
            return unexpected("--for");
        }
        let command = match first.as_str() {
            "list" => Command::Shares { json },
            "stop" => Command::ShareStop {
                which: self.0.next(),
            },
            "extend" => Command::ShareExtend {
                which: self.0.next(),
                seconds: seconds.unwrap_or(DEFAULT_EXTENSION),
            },
            _ => return Err(UsageError::ShareWithWhom),
        };
        self.end()?;
        Ok(command)
    }

    /// `tcp|udp <port>`, autant de fois que voulu.
    fn ports(&mut self) -> Result<Vec<(Protocol, PortRange)>, UsageError> {
        let mut ports = Vec::new();
        while let Some(word) = self.0.next() {
            let protocol = match word.as_str() {
                "tcp" => Protocol::Tcp,
                "udp" => Protocol::Udp,
                _ => return Err(UsageError::UnexpectedArgument(word)),
            };
            ports.push((protocol, port_range(self.next()?)?));
        }
        Ok(ports)
    }

    /// `<membre> [tcp|udp] <port>`.
    fn question(&mut self) -> Result<Question, UsageError> {
        let member = self.next()?;
        let mut word = self.next()?;
        let protocol = match word.as_str() {
            "tcp" => Some(Protocol::Tcp),
            "udp" => Some(Protocol::Udp),
            _ => None,
        };
        if protocol.is_some() {
            word = self.next()?;
        }
        Ok(Question {
            member,
            protocol: protocol.unwrap_or(Protocol::Tcp),
            port: port(word)?,
        })
    }

    /// `<groupe>`, puis comme [`Self::reach`].
    fn permission(
        &mut self,
        member: Option<String>,
        except: Vec<Exclusion>,
    ) -> Result<Permission, UsageError> {
        let group = self.next()?;
        let Reach { direction, target } = self.reach()?;
        if target == Target::All && member.is_some() {
            return Err(UsageError::UnexpectedArgument("all".to_owned()));
        }
        if !except.is_empty() && !matches!(target, Target::Ports(..)) {
            return Err(UsageError::UnexpectedArgument("--except".to_owned()));
        }
        Ok(Permission {
            group,
            member,
            direction,
            target,
            except,
        })
    }

    /// `in|out tcp|udp <port>`, `in|out <service>` ou `out all`.
    fn reach(&mut self) -> Result<Reach, UsageError> {
        let direction = self.next()?;
        let direction = match direction.as_str() {
            "in" => Direction::Incoming,
            "out" => Direction::Outgoing,
            _ => return Err(UsageError::UnexpectedArgument(direction)),
        };
        let word = self.next()?;
        let target = match word.as_str() {
            "tcp" => Target::Ports(Protocol::Tcp, port_range(self.next()?)?),
            "udp" => Target::Ports(Protocol::Udp, port_range(self.next()?)?),
            "all" if direction == Direction::Outgoing => Target::All,
            "all" => return Err(UsageError::UnexpectedArgument(word)),
            _ => Target::Service(word),
        };
        Ok(Reach { direction, target })
    }
}

/// `45s`, `30min`, `2h`, `1h30` ou `1j`, en secondes.
pub fn duration(word: String) -> Result<u64, UsageError> {
    let invalid = || UsageError::InvalidDuration(word.clone());
    let (mut total, mut after_hours) = (0_u64, false);
    let mut rest = word.as_str();
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit());
        let (number, after) = rest.split_at(digits.unwrap_or(rest.len()));
        let letters = after.find(|c: char| c.is_ascii_digit());
        let (unit, after) = after.split_at(letters.unwrap_or(after.len()));
        let unit_seconds = match unit {
            "s" => 1,
            "m" | "min" => 60,
            // `1h30`
            "" if after_hours => 60,
            "h" => 3600,
            "d" | "j" => 24 * 3600,
            _ => return Err(invalid()),
        };
        total = number
            .parse::<u64>()
            .ok()
            .and_then(|number| number.checked_mul(unit_seconds))
            .and_then(|seconds| seconds.checked_add(total))
            .ok_or_else(invalid)?;
        after_hours = unit == "h";
        rest = after;
    }
    if (1..=MAX_SECONDS).contains(&total) {
        Ok(total)
    } else {
        Err(invalid())
    }
}

/// La vie d'une invitation.
pub fn lifetime(seconds: u64) -> Result<u32, UsageError> {
    u32::try_from(seconds)
        .ok()
        .filter(|seconds| *seconds <= MAX_LIFETIME)
        .ok_or_else(|| UsageError::InvalidDuration(format!("{seconds} s")))
}

pub fn addresses(words: impl Iterator<Item = String>) -> Result<Vec<IpAddr>, UsageError> {
    words
        .map(|word| word.parse().map_err(|_| UsageError::InvalidAddress(word)))
        .collect()
}

/// Un port ou une plage, sinon le nom d'un service.
pub fn exclusion(word: String) -> Exclusion {
    match port_range(word.clone()) {
        Ok(range) => Exclusion::Ports(range),
        Err(_) => Exclusion::Service(word),
    }
}

pub fn port(word: String) -> Result<u16, UsageError> {
    match word.parse() {
        Ok(port) if port > 0 => Ok(port),
        _ => Err(UsageError::InvalidPort(word)),
    }
}

/// `80` ou `3000-3999`.
pub fn port_range(word: String) -> Result<PortRange, UsageError> {
    let (from, to) = word.split_once('-').unwrap_or((&word, &word));
    match (from.parse(), to.parse()) {
        (Ok(from), Ok(to)) if 0 < from && from <= to => Ok(PortRange { from, to }),
        _ => Err(UsageError::InvalidPort(word)),
    }
}
