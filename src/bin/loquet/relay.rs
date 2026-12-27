//! `loquet relay` : inviter quelqu'un par un relais, et répondre à une invitation. L'interface
//! attend le relais avec le même code.

use std::{
    io::{self, BufRead as _, Read as _},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use loquet::protocol::{Progress, RelayFailure, RelayGuest, RelayInfo, Request, Response};
use loquet_control::{MAX_CODE, Refusal as RelayRefusal, Ticket};

use crate::{ask, messages::Messages};

/// Le temps que le lien démarre et que le relais réponde.
const RELAY_TIMEOUT: Duration = Duration::from_secs(30);

/// Le temps que l'autre PC réponde, s'il est allumé.
const FRIEND_TIMEOUT: Duration = Duration::from_secs(20);

/// Ce qu'on attend d'un relais.
#[derive(Clone)]
pub enum Awaited {
    /// Le code à donner à ce membre.
    Code(String),
    /// Un téléphone pour ce membre.
    Phone(String),
    /// D'entrer sur le relais, ou que l'invitant réponde.
    Welcome,
}

/// Le code à donner, une fois que le relais le connaît.
pub fn invite(request: &Request, messages: &Messages) -> Result<String, String> {
    let Request::RelayInvite { member, .. } = request else {
        unreachable!("only called with an invitation");
    };
    let ticket = start(request, messages)?;
    eprintln!("{}", messages.contacting_relay);
    let awaited = Awaited::Code(member.clone());
    match follow(&ticket, &awaited, &AtomicBool::new(false), messages)? {
        Progress::Ready { code, only_known } => {
            eprintln!("{}", messages.invitation_ready.replace("{}", member));
            if only_known {
                eprintln!("{}", messages.only_known);
            }
            // Le code seul sur la sortie, pour pouvoir le copier ou l'envoyer ailleurs.
            Ok(code)
        }
        Progress::Failed(failure) => Err(describe_failure(&failure, messages).to_owned()),
        _ => Err(messages.relay_silent.to_owned()),
    }
}

/// Le code tapé ou collé, ou reçu d'un autre programme.
pub fn read_code(messages: &Messages) -> Result<String, String> {
    eprint!("{} ", messages.enter_code);
    let mut code = String::new();
    let mut input = io::stdin().lock().take(MAX_CODE as u64 + 2);
    input
        .read_line(&mut code)
        .map_err(|error| error.to_string())?;
    Ok(code.trim().to_owned())
}

pub fn join(request: &Request, messages: &Messages) -> Result<String, String> {
    let ticket = start(request, messages)?;
    eprintln!("{}", messages.contacting_relay);
    match follow(
        &ticket,
        &Awaited::Welcome,
        &AtomicBool::new(false),
        messages,
    )? {
        Progress::Joined {
            link,
            member,
            admin,
        } => {
            let mut lines = vec![match member {
                Some(member) => messages.joined.replace("{}", &member),
                None => messages.joined_relay.replace("{}", &link),
            }];
            if admin {
                lines.push(messages.can_invite.to_owned());
            }
            Ok(lines.join("\n"))
        }
        Progress::Failed(failure) => Err(describe_failure(&failure, messages).to_owned()),
        Progress::Waiting => Ok(messages.waiting_for_inviter.to_owned()),
        _ => Ok(messages.relay_silent_join.to_owned()),
    }
}

pub fn start(request: &Request, messages: &Messages) -> Result<Ticket, String> {
    match ask(request, messages)? {
        Response::RelayStarted(ticket) => Ok(ticket),
        Response::Refused(refusal) => Err(messages.refusal(&refusal)),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

/// La fin, ou là où on en est quand il ne sert plus à rien d'attendre.
///
/// Un code ou un téléphone qui arriverait plus tard, sans personne pour le lire, ne sert à rien :
/// si le relais se tait, ou si `stop` devient vrai, l'invitation est annulée, et la réponse est
/// [`Progress::Contacting`].
pub fn follow(
    ticket: &Ticket,
    awaited: &Awaited,
    stop: &AtomicBool,
    messages: &Messages,
) -> Result<Progress, String> {
    let progress = wait(ticket, stop, messages)?;
    let is_unread = match progress {
        Progress::Contacting => true,
        Progress::Ready { .. } => stop.load(Ordering::SeqCst),
        _ => false,
    };
    let (Awaited::Code(member) | Awaited::Phone(member)) = awaited else {
        return Ok(progress);
    };
    if !is_unread {
        return Ok(progress);
    }
    let cancel = Request::RelayCancel {
        member: member.clone(),
        only: Some(*ticket),
    };
    match (ask(&cancel, messages)?, awaited) {
        // Le relais vient de répondre : le téléphone est ajouté.
        (Response::Refused(_), Awaited::Phone(_)) => wait(ticket, stop, messages),
        // Quelqu'un vient d'y répondre.
        (Response::Refused(refusal), _) => Err(messages.refusal(&refusal)),
        _ => Ok(Progress::Contacting),
    }
}

fn wait(ticket: &Ticket, stop: &AtomicBool, messages: &Messages) -> Result<Progress, String> {
    let start = Instant::now();
    let mut delivered_at = None;
    loop {
        let progress = match ask(&Request::RelayProgress(*ticket), messages)? {
            Response::RelayProgress(progress) => progress,
            _ => return Err(messages.version_mismatch.to_owned()),
        };
        let is_late = match progress {
            Progress::Contacting => start.elapsed() > RELAY_TIMEOUT,
            Progress::Waiting => {
                let since = *delivered_at.get_or_insert_with(Instant::now);
                since.elapsed() > FRIEND_TIMEOUT
            }
            _ => true,
        };
        if is_late || stop.load(Ordering::SeqCst) {
            return Ok(progress);
        }
        thread::sleep(Duration::from_millis(500));
    }
}

pub fn describe_failure(failure: &RelayFailure, messages: &Messages) -> &'static str {
    match failure {
        RelayFailure::Refused(RelayRefusal::UnknownInvitation) => messages.invitation_gone,
        RelayFailure::Refused(RelayRefusal::NotAllowed) => messages.only_known_pcs,
        RelayFailure::Refused(RelayRefusal::NotRegistered) => messages.not_registered,
        RelayFailure::Refused(RelayRefusal::Full) => messages.relay_full,
        RelayFailure::Tampered => messages.tampered,
        RelayFailure::UnsafeAddress => messages.unsafe_address,
        RelayFailure::CannotAdd => messages.cannot_add,
        RelayFailure::SensitiveOpen => messages.phone_sensitive,
    }
}

pub fn fetch(messages: &Messages) -> Result<Vec<RelayInfo>, String> {
    match ask(&Request::RelayList, messages)? {
        Response::Relays(relays) => Ok(relays),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

pub fn list(messages: &Messages) -> Result<String, String> {
    let relays = fetch(messages)?;
    if relays.is_empty() {
        return Ok(messages.no_relays.to_owned());
    }
    let relays: Vec<String> = relays
        .iter()
        .map(|relay| describe(relay, messages))
        .collect();
    Ok(relays.join("\n\n"))
}

/// Celui à qui ce PC a donné une invitation, et le temps qui lui reste.
pub fn describe_invited(guest: &RelayGuest, messages: &Messages) -> String {
    describe_guest(messages.invited, guest)
}

/// Celui dont ce PC a accepté l'invitation, ou le relais lui-même.
pub fn describe_joining(inviter: &RelayGuest, messages: &Messages) -> String {
    match inviter.member.as_str() {
        "" => messages.joining_relay.to_owned(),
        _ => describe_guest(messages.joining, inviter),
    }
}

fn describe_guest(template: &str, guest: &RelayGuest) -> String {
    let hours = guest.seconds_left.div_ceil(3600).to_string();
    let line = template.replace("{hours}", &hours);
    line.replace("{}", &guest.member)
}

fn describe(relay: &RelayInfo, messages: &Messages) -> String {
    let address = relay.address.map(|address| address.to_string());
    let mut first = format!(
        "{} ({}, {})",
        relay.link,
        address.unwrap_or_default(),
        relay.endpoint
    );
    if relay.admin {
        first += &format!(", {}", messages.may_invite);
    }
    let mut lines = vec![first];
    let members = relay.members.iter();
    lines.extend(members.map(|(member, device)| format!("  {member}: {device}")));
    let invited = relay.invited.iter();
    lines.extend(invited.map(|guest| format!("  {}", describe_invited(guest, messages))));
    let joining = relay.joining.iter();
    lines.extend(joining.map(|guest| format!("  {}", describe_joining(guest, messages))));
    if relay.to_separate > 0 {
        let count = relay.to_separate.to_string();
        lines.push(format!("  {}", messages.to_separate.replace("{}", &count)));
    }
    lines.join("\n")
}
