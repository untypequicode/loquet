//! `loquet check` : la réponse du test d'accès, et son code de retour.

use std::{
    io::{self, Write},
    process::ExitCode,
};

use loquet::{
    check::{Blocked, Check, Doubt, Question, Verdict},
    protocol::{LinkKind, Request, Response},
};

use crate::{ask, join, messages::Messages};

const NO: u8 = 1;

/// Le même que pour une demande mal écrite : dans les deux cas, il n'y a pas de réponse.
const NO_ANSWER: u8 = 2;

pub fn run(question: Question, json: bool, messages: &Messages) -> ExitCode {
    let check = match ask(&Request::Check(question), messages) {
        Ok(Response::Check(check)) => Ok(check),
        Ok(Response::Refused(refusal)) => Err(messages.refusal(&refusal)),
        Ok(_) => Err(messages.version_mismatch.to_owned()),
        Err(message) => Err(message),
    };
    let check = match check {
        Ok(check) => check,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(NO_ANSWER);
        }
    };
    let output = if json {
        serde_json::to_string(&check).expect("a check is always valid JSON")
    } else {
        describe(&check, messages)
    };
    if writeln!(io::stdout(), "{output}").is_err() {
        return ExitCode::from(NO_ANSWER);
    }
    match check.verdict {
        Verdict::Yes => ExitCode::SUCCESS,
        Verdict::No(_) => ExitCode::from(NO),
        Verdict::Unknown(_) => ExitCode::from(NO_ANSWER),
    }
}

pub fn describe(check: &Check, messages: &Messages) -> String {
    let Question {
        member,
        protocol,
        port,
    } = &check.question;
    let answer = match check.verdict {
        Verdict::Yes => messages.check_yes,
        Verdict::No(_) => messages.check_no,
        Verdict::Unknown(_) => messages.check_unknown,
    };
    let answer = answer
        .replace("{port}", &format!("{protocol} {port}"))
        .replace("{member}", member);
    let mut lines = vec![answer];
    lines.extend(reason(&check.verdict, messages));

    let mut addresses = check.addresses.iter();
    if addresses.any(|address| address.verdict != check.verdict) {
        for address in &check.addresses {
            let answer = match address.verdict {
                Verdict::Yes => messages.yes,
                Verdict::No(_) => messages.no,
                Verdict::Unknown(_) => messages.unknown,
            };
            let mut line = format!("  {} ({}): {answer}", address.device, address.address);
            if let Some(reason) = reason(&address.verdict, messages) {
                line += &format!(". {reason}");
            }
            lines.push(line);
        }
    }
    lines.push(messages.check_limit.to_owned());
    let mut addresses = check.addresses.iter();
    if addresses.any(|address| address.via == LinkKind::Tailscale) {
        lines.push(messages.check_tailscale_limit.to_owned());
    }
    lines.join("\n")
}

fn reason(verdict: &Verdict, messages: &Messages) -> Option<String> {
    let (template, detail) = match verdict {
        Verdict::Yes => return None,
        Verdict::Unknown(Doubt::Redirected) => (messages.redirected, String::new()),
        Verdict::No(blocked) => match blocked {
            Blocked::Lockdown => (messages.blocked_by_lockdown, String::new()),
            Blocked::NoAddress { group } => (messages.no_address, group.clone()),
            Blocked::NoLink { group } => (messages.no_link, group.clone()),
            Blocked::LinkStopped { link } => (messages.link_stopped, link.clone()),
            Blocked::NoKey { link } => (messages.no_key, link.clone()),
            Blocked::NotShared { device } => (messages.not_shared, device.clone()),
            Blocked::GroupOff { group } => (messages.group_off, group.clone()),
            Blocked::OpeningExpired { group } => (messages.opening_expired, group.clone()),
            Blocked::NotPermitted => (messages.not_permitted, String::new()),
            Blocked::AddressDisabled { conflict } => {
                let reason = messages.conflict_reason(conflict);
                (messages.address_disabled, reason.to_owned())
            }
            Blocked::NotListening => (messages.not_listening, String::new()),
            Blocked::ListensElsewhere { listening_on } => {
                let is_local = listening_on.iter().all(|address| address.is_loopback());
                let template = if is_local {
                    messages.listens_locally
                } else {
                    messages.listens_elsewhere
                };
                (template, join(listening_on))
            }
        },
    };
    Some(template.replace("{}", &detail))
}
