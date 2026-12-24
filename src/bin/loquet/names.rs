//! Les noms simples, dans la sortie de `loquet status` et dans les refus.

use loquet::protocol::{Name, NameOwner, NameProblem};

use crate::{join, messages::Messages};

pub fn describe(names: &[Name], messages: &Messages) -> String {
    let mut lines = vec![messages.names.to_owned()];
    lines.extend(names.iter().map(|name| describe_name(name, messages)));
    lines.join("\n  ")
}

/// `portable: bob, portable (10.90.0.4)`, ou `bureau: Mes PC (10.77.0.1)`
pub fn describe_name(name: &Name, messages: &Messages) -> String {
    let host = name.host.as_deref().unwrap_or(messages.no_name);
    let owner = match name.own_device {
        true => messages.tui.own_devices,
        false => &name.member,
    };
    let mut line = format!("{host}: {owner}");
    if let Some(device) = name.device.as_ref().or(name.primary.as_ref()) {
        line += &format!(", {device}");
    }
    if let Some(problem) = &name.problem {
        line += &format!(" ({})", describe_problem(problem, messages));
        return line;
    }
    line += &format!(" ({})", join(&name.addresses));
    if let Some(host) = &name.shares_address_with {
        line += &format!(", {}", messages.shares_address.replace("{}", host));
    }
    line
}

pub fn refusal(name: &str, problem: &NameProblem, messages: &Messages) -> String {
    messages.name_refused.replacen("{}", name, 1).replacen(
        "{}",
        &describe_problem(problem, messages),
        1,
    )
}

fn describe_problem(problem: &NameProblem, messages: &Messages) -> String {
    let (host, owner) = match problem {
        NameProblem::Unusable => return messages.unusable_name.to_owned(),
        NameProblem::NoPrimary => return messages.no_primary.to_owned(),
        NameProblem::NoAddress => return messages.no_usable_address.to_owned(),
        NameProblem::Taken(host, owner) => (host, owner),
    };
    let template = match owner {
        NameOwner::ThisPc => messages.taken_by_this_pc,
        NameOwner::DeclaredHost => messages.taken_by_declared_host,
        NameOwner::OwnDevice => messages.taken_by_own_device,
        NameOwner::Member(_) => messages.taken_by_member,
        NameOwner::Device { .. } => messages.taken_by_device,
    };
    let text = template.replacen("{}", host, 1);
    match owner {
        NameOwner::Member(member) => text.replacen("{member}", member, 1),
        NameOwner::Device { member, device } => text
            .replacen("{member}", member, 1)
            .replacen("{device}", device, 1),
        _ => text,
    }
}
