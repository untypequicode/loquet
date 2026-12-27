//! La commande `loquet`, sans droits root : elle demande tout à `loquetd`.

mod agent;
mod args;
mod check;
mod export;
mod import;
mod messages;
mod names;
mod notify;
mod own_devices;
mod phone;
mod relay;
mod share;
mod tray;
mod tui;
mod vpn;

use std::{
    io::{self, IsTerminal, Write},
    os::unix::net::UnixStream,
    process::ExitCode,
    time::Duration,
};

use loquet::protocol::{
    Access, CatalogEntry, Connection, Device, Direction, Group, LinkInfo, Member, Opening,
    PortRange, Ports, Reach, Request, Response, SOCKET_PATH, Scope, Service, Status, Target,
};

use agent::Agent;
use args::{Command, UsageError};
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
        Ok(Command::Version) => Ok(concat!("loquet ", env!("CARGO_PKG_VERSION")).to_owned()),
        Ok(Command::Status { json }) => fetch_status(messages).map(|status| {
            if json {
                serde_json::to_string(&status).expect("a status is always valid JSON")
            } else {
                describe(&status, messages)
            }
        }),
        Ok(Command::Check { question, json }) => return check::run(question, json, messages),
        Ok(Command::Services) => {
            fetch_services(messages).map(|catalog| describe_catalog(&catalog, messages))
        }
        Ok(Command::Links) => fetch_links(messages).map(|links| describe_links(&links, messages)),
        Ok(Command::ExportNix { group }) => export_nix(group, messages),
        Ok(Command::Change(change)) => apply(Request::Change(change), messages),
        Ok(Command::Open {
            group,
            scope,
            lasting,
        }) => apply(
            Request::Open {
                group,
                scope,
                lasting,
            },
            messages,
        ),
        Ok(Command::Extend {
            group,
            scope,
            seconds,
        }) => apply(
            Request::Extend {
                group,
                scope,
                seconds,
                opening: None,
            },
            messages,
        ),
        Ok(Command::RelayInvite(request)) => relay::invite(&request, messages),
        Ok(Command::RelayPhone {
            member,
            group,
            relay,
        }) => phone::add(member, group, relay, messages),
        Ok(Command::Phone {
            member,
            file,
            group,
            device,
        }) => phone::add_from_file(&file, member, group, device, messages),
        Ok(Command::RelayJoin {
            code,
            link,
            member,
            group,
        }) => {
            let code = code.map_or_else(|| relay::read_code(messages), Ok);
            code.and_then(|code| {
                let request = Request::RelayJoin {
                    code,
                    link,
                    member,
                    group,
                };
                relay::join(&request, messages)
            })
        }
        Ok(Command::RelayCancel { member }) => {
            apply(Request::RelayCancel { member, only: None }, messages)
        }
        Ok(Command::Relays) => relay::list(messages),
        Ok(Command::Share {
            path,
            with,
            seconds,
        }) => share::start(&path, with, seconds, messages),
        Ok(Command::Shares { json }) => share::list(json, messages),
        Ok(Command::ShareStop { which }) => share::stop(which.as_deref(), messages),
        Ok(Command::ShareExtend { which, seconds }) => {
            share::extend(which.as_deref(), seconds, messages)
        }
        Ok(Command::ShareServer) => share::server::run().map(|()| String::new()),
        Ok(Command::ShareEnded) => share::server::ended().map(|()| String::new()),
        Ok(Command::MemberPage) => share::member::run().map(|()| String::new()),
        Ok(Command::Notify) => notify::run(messages).map(|()| String::new()),
        Ok(Command::Tray { terminal }) => tray::run(terminal, messages).map(|()| String::new()),
        Ok(Command::Import { file, name }) => import::import(&file, name.as_deref(), messages),
        Ok(Command::VpnOn { link }) => apply(Request::VpnOn { link }, messages),
        Ok(Command::VpnOff) => apply(Request::VpnOff, messages),
        Ok(Command::VpnList { json }) => fetch_links(messages).map(|links| {
            if json {
                vpn::to_json(&links)
            } else {
                vpn::describe_links(&links, messages)
            }
        }),
        Ok(Command::LinkRemove { link, force }) => {
            apply(Request::LinkRemove { link, force }, messages)
        }
        Ok(Command::Close { group, scope }) => apply(Request::Close { group, scope }, messages),
        Ok(Command::Lockdown { lift: false }) => apply(Request::Lockdown, messages),
        Ok(Command::Lockdown { lift: true }) => apply(Request::LiftLockdown, messages),
        Err(UsageError::MissingCommand)
            if io::stdin().is_terminal() && io::stdout().is_terminal() =>
        {
            tui::run(messages).map(|()| String::new())
        }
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
fn apply(request: Request, messages: &Messages) -> Result<String, String> {
    match ask(&request, messages)? {
        Response::Changed { removed, sensitive } => {
            let mut notes: Vec<String> = removed
                .iter()
                .map(|member| messages.reminder(member))
                .collect();
            if !sensitive.is_empty() {
                notes.push(
                    messages
                        .sensitive_added
                        .replace("{}", &sensitive.join(", ")),
                );
            }
            Ok(notes.join("\n"))
        }
        Response::LockedDown { not_saved: None } => Ok(messages.locked_down.to_owned()),
        Response::LockedDown {
            not_saved: Some(error),
        } => Err(messages.lockdown_not_saved.replace("{}", &error)),
        Response::FullTunnel(tunnel) => Ok(vpn::describe(&tunnel, messages)),
        Response::Refused(refusal) => Err(messages.refusal(&refusal)),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

/// L'état donné par `loquetd`, ou l'explication à afficher.
fn fetch_status(messages: &Messages) -> Result<Status, String> {
    match ask(&Request::Status, messages)? {
        Response::Status(status) => Ok(status),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

fn fetch_services(messages: &Messages) -> Result<Vec<CatalogEntry>, String> {
    match ask(&Request::Services, messages)? {
        Response::Services(services) => Ok(services),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

fn fetch_links(messages: &Messages) -> Result<Vec<LinkInfo>, String> {
    match ask(&Request::Links, messages)? {
        Response::Links(links) => Ok(links),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

fn describe_catalog(services: &[CatalogEntry], messages: &Messages) -> String {
    let lines: Vec<String> = services
        .iter()
        .map(|CatalogEntry { service, .. }| {
            let mut line = describe_service(service);
            if service.sensitive {
                line += &format!(", {}", messages.sensitive);
            }
            line
        })
        .collect();
    lines.join("\n")
}

/// `lq-freebox (10.90.0.2, box.example:51820)`, puis « relais » et « NixOS » s'il y a lieu.
fn describe_links(links: &[LinkInfo], messages: &Messages) -> String {
    if links.is_empty() {
        return messages.no_links.to_owned();
    }
    let lines: Vec<String> = links
        .iter()
        .map(|link| {
            let mut line = format!("{} ({}, {})", link.name, join(&link.addresses), link.end());
            if link.relay {
                line += &format!(", {}", messages.relay);
            }
            if link.in_nixos {
                line += ", NixOS";
            }
            line
        })
        .collect();
    lines.join("\n")
}

/// Le code Nix du groupe. Les alertes y sont, et aussi sur la sortie d'erreur, au cas
/// où ce code part dans un fichier.
fn export_nix(group: String, messages: &Messages) -> Result<String, String> {
    match ask(&Request::Export { group }, messages)? {
        Response::Export(export) => {
            let warnings = export::warnings(&export, messages);
            for warning in &warnings {
                eprintln!("{warning}");
            }
            Ok(export::to_nix(&export, &warnings, messages))
        }
        Response::Refused(refusal) => Err(messages.refusal(&refusal)),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

/// La réponse de `loquetd`, ou pourquoi il n'y en a pas.
fn ask(request: &Request, messages: &Messages) -> Result<Response, String> {
    let ask_here = |sensitive: &[String], _: &UnixStream| {
        // Avant la question : c'est elle que l'alerte explique.
        if !sensitive.is_empty() {
            let names = sensitive.join(", ");
            eprintln!("{}", messages.password_for_sensitive.replace("{}", &names));
        }
        Agent::start()
    };
    exchange(request, ask_here).map_err(|error| describe_error(&error, messages))
}

fn describe_error(error: &io::Error, messages: &Messages) -> String {
    match error.kind() {
        io::ErrorKind::InvalidData => messages.version_mismatch.to_owned(),
        io::ErrorKind::PermissionDenied => messages.not_allowed.to_owned(),
        _ => format!("{} ({error})", messages.service_unavailable),
    }
}

/// `prepare` reçoit les services sensibles, juste avant que polkit ne demande le mot de
/// passe. Ce qu'il rend est gardé jusqu'à la réponse.
fn exchange<T>(
    request: &Request,
    prepare: impl FnOnce(&[String], &UnixStream) -> T,
) -> io::Result<Response> {
    let stream = UnixStream::connect(SOCKET_PATH)?;
    let mut service = Connection::new(stream, SERVICE_TIMEOUT);
    service.send(request)?;
    let response = service.receive()?;
    let Response::PasswordNeeded { sensitive } = response else {
        return Ok(response);
    };
    let _prepared = prepare(&sensitive, service.stream());
    service.restart_timeout(PASSWORD_TIMEOUT);
    service.send(&Request::ReadyForPassword)?;
    service.receive()
}

fn describe(status: &Status, messages: &Messages) -> String {
    let mut sections = Vec::new();
    if status.lockdown {
        sections.push(messages.lockdown.to_owned());
    }
    if let Some(tunnel) = &status.full_tunnel {
        let mut section = vpn::describe(tunnel, messages);
        if status.lockdown {
            section += &format!("\n  {}", messages.tunnel_in_lockdown);
        }
        sections.push(section);
    }
    let own_devices = status.own_devices.iter();
    sections.extend(own_devices.map(|devices| own_devices::describe(devices, messages)));
    if status.groups.is_empty() {
        sections.push(messages.no_groups.to_owned());
    }
    sections.extend(status.groups.iter().map(|group| {
        let mut part = describe_group(group, messages);
        let mut others = status.groups.iter();
        if !group.permanent && others.any(|other| other.permanent && other.name == group.name) {
            part += &format!("\n  {}", messages.also_in_nixos);
        }
        part
    }));
    if !status.shares.is_empty() {
        let shares = share::describe(&status.shares, messages);
        let shares = shares.replace('\n', "\n  ");
        sections.push(format!("{}\n  {shares}", messages.shares));
    }
    if !status.away_links.is_empty() {
        sections.push(vpn::describe_away(&status.away_links, messages));
    }
    if !status.names.is_empty() {
        sections.push(names::describe(&status.names, messages));
    }
    if !status.shared_devices.is_empty() {
        let devices = own_devices::describe_shared(&status.shared_devices, messages);
        sections.push(devices);
    }
    if !status.conflicts.is_empty() {
        let conflicts = status.conflicts.iter();
        let lines: Vec<String> = conflicts.map(|c| messages.conflict(c)).collect();
        sections.push(format!("{}\n  {}", messages.conflicts, lines.join("\n  ")));
    }
    sections.join("\n\n")
}

fn describe_group(group: &Group, messages: &Messages) -> String {
    let mut lines = vec![group.name.clone()];
    lines[0] += &describe_state(group, messages);

    let is_whole = |opening: &&Opening| opening.scope == Default::default();
    let partial: Vec<&Opening> = group.openings.iter().filter(|o| !is_whole(o)).collect();
    if !partial.is_empty() {
        lines.push(format!("  {}", messages.openings));
        for opening in partial {
            lines.push(format!("    {}", describe_opening(opening, messages)));
        }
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
    if !group.sensitive.is_empty() {
        lines.push(format!("  {}", messages.sensitive_accesses));
        lines.push(format!("    {}", group.sensitive.join(", ")));
    }
    lines.join("\n")
}

/// Ce qui suit le nom du groupe, entre parenthèses.
fn describe_state(group: &Group, messages: &Messages) -> String {
    let whole = group
        .openings
        .iter()
        .find(|opening| opening.scope == Default::default());
    let mut states = Vec::new();
    if group.permanent {
        states.push(messages.permanent.to_owned());
    }
    if let Some(opening) = whole {
        states.push(messages.open.to_owned());
        states.push(describe_end(opening, messages));
    } else if !group.openings.is_empty() {
        states.push(messages.partly_open.to_owned());
    } else if !group.active {
        let state = if group.permanent {
            messages.closed
        } else {
            messages.off
        };
        states.push(state.to_owned());
    }
    format!(" ({})", states.join(", "))
}

/// Le membre, l'autorisation et la fin.
fn describe_opening(opening: &Opening, messages: &Messages) -> String {
    let scope = describe_scope(&opening.scope, messages);
    format!("{scope}, {}", describe_end(opening, messages))
}

/// Le membre et l'autorisation.
fn describe_scope(scope: &Scope, messages: &Messages) -> String {
    let member = scope.member.as_deref();
    let mut parts = vec![member.unwrap_or(messages.whole_group).to_owned()];
    if let Some(Reach { direction, target }) = &scope.permission {
        let direction = match direction {
            Direction::Incoming => messages.incoming,
            Direction::Outgoing => messages.outgoing,
        };
        let target = match target {
            Target::All => messages.everything.to_owned(),
            Target::Ports(protocol, range) => format!("{protocol} {range}"),
            Target::Service(name) => name.clone(),
        };
        parts.push(format!("{direction} {target}"));
    }
    parts.join(", ")
}

fn describe_end(opening: &Opening, messages: &Messages) -> String {
    match opening.seconds_left {
        Some(seconds) => describe_time_left(seconds, messages),
        None => messages.until_reboot.to_owned(),
    }
}

fn describe_time_left(seconds: u64, messages: &Messages) -> String {
    let time = if seconds < 60 {
        format!("{seconds} s")
    } else {
        let minutes = seconds.div_ceil(60);
        let (days, hours, minutes) = (minutes / 1440, minutes / 60 % 24, minutes % 60);
        let parts: Vec<String> = [(days, messages.day), (hours, "h"), (minutes, "min")]
            .into_iter()
            .filter(|(count, _)| *count > 0)
            .map(|(count, unit)| format!("{count} {unit}"))
            .collect();
        parts.join(" ")
    };
    messages.time_left.replace("{}", &time)
}

fn describe_member(member: &Member, messages: &Messages) -> Vec<String> {
    let devices: Vec<String> = member
        .devices
        .iter()
        .map(|device| describe_device(device, messages))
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

/// `portable (10.90.0.4 ; Tailscale 100.64.0.2)`
fn describe_device(device: &Device, messages: &Messages) -> String {
    format!(
        "{} ({})",
        device.name,
        describe_device_links(device, messages)
    )
}

fn describe_device_links(device: &Device, messages: &Messages) -> String {
    let mut links = Vec::new();
    if !device.addresses.is_empty() {
        links.push(join(&device.addresses));
    }
    links.extend(device.tailscale.iter().map(|tailscale| {
        if tailscale.addresses.is_empty() {
            messages.not_on_tailscale.to_owned()
        } else {
            format!("Tailscale {}", join(&tailscale.addresses))
        }
    }));
    links.join(" ; ")
}

fn describe_access(access: &Access, messages: &Messages) -> Vec<String> {
    match access {
        Access::All => vec![messages.everything.to_owned()],
        Access::Only(ports) => describe_ports(ports),
    }
}

fn describe_ports(ports: &Ports) -> Vec<String> {
    let mut lines = describe_ranges(&ports.tcp, &ports.udp);
    lines.extend(ports.services.iter().map(describe_service));
    lines
}

/// Le nom, puis les ports entre parenthèses. Le nom seul si le service a disparu.
fn describe_service(service: &Service) -> String {
    let ports = describe_ranges(&service.tcp, &service.udp);
    if ports.is_empty() {
        service.name.clone()
    } else {
        format!("{} ({})", service.name, ports.join(", "))
    }
}

fn describe_ranges(tcp: &[PortRange], udp: &[PortRange]) -> Vec<String> {
    [("TCP", tcp), ("UDP", udp)]
        .into_iter()
        .filter(|(_, ranges)| !ranges.is_empty())
        .map(|(protocol, ranges)| format!("{protocol} {}", join(ranges)))
        .collect()
}

fn join(items: &[impl ToString]) -> String {
    let items: Vec<String> = items.iter().map(ToString::to_string).collect();
    items.join(", ")
}
