//! `loquet share` : donner un fichier ou un dossier à quelqu'un, pour une durée.
//!
//! `loquetd` décide qui peut le joindre et jusqu'à quand. Un petit serveur, lancé à part sous
//! le compte du propriétaire, ne fait que lire.

mod files;
mod http;
pub mod member;
mod page;
pub mod path;
pub mod server;
mod text;
mod unit;

use loquet::protocol::{Recipient, Request, Response, Share, Status};

use crate::{apply, args::With, ask, describe_time_left, fetch_status, messages::Messages};

/// Les commandes que systemd lance, absentes de l'aide.
pub const SERVER: &str = "share-server";
pub const ENDED: &str = "share-ended";
pub const MEMBER_PAGE: &str = "member-page";

/// La durée d'un partage quand on ne la donne pas : 2 h, comme une ouverture.
pub const DEFAULT_SECONDS: u64 = 2 * 60 * 60;

/// Vérifie le chemin, puis lance le serveur, qui fait ouvrir son port.
pub fn launch(
    with: &Recipient,
    path: &str,
    seconds: u64,
    messages: &Messages,
) -> Result<Response, String> {
    if rustix::process::getuid().is_root() {
        return Err(messages.share_as_root.to_owned());
    }
    let chosen = path::choose(path, messages)?;
    let job = server::Job {
        with: with.clone(),
        path: chosen.path,
        seconds,
    };
    unit::start(chosen.file, &job, messages)
}

pub fn start(path: &str, with: With, seconds: u64, messages: &Messages) -> Result<String, String> {
    // D'abord le chemin : c'est ce qu'on se trompe le plus à écrire.
    let chosen = path::choose(path, messages)?;
    let with = recipient(&fetch_status(messages)?, with, messages)?;
    match launch(&with, &chosen.path, seconds, messages)? {
        Response::Shared(share) => {
            let mut lines = vec![shared(&share, messages)];
            if chosen.was_link {
                lines.push(format!(
                    "  {}",
                    messages.share_link.replace("{}", &share.path)
                ));
            }
            lines.extend(addresses(&share, messages).map(|line| format!("  {line}")));
            lines.extend(warning(&share, messages).map(str::to_owned));
            Ok(lines.join("\n"))
        }
        Response::Refused(refusal) => Err(messages.refusal(&refusal)),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

/// « maquette.html » est partagé avec bob, encore 2 h.
pub fn shared(share: &Share, messages: &Messages) -> String {
    let left = describe_time_left(share.seconds_left, messages);
    messages
        .shared
        .replace("{left}", &left)
        .replace("{with}", &with(&share.with, messages))
        .replacen("{}", name(share), 1)
}

pub fn name(share: &Share) -> &str {
    let name = share.path.rsplit_once('/').map_or("", |(_, name)| name);
    if name.is_empty() { &share.path } else { name }
}

pub fn with(with: &Recipient, messages: &Messages) -> String {
    match with {
        Recipient::OwnDevices => messages.tui.own_devices.to_owned(),
        Recipient::Member(name) | Recipient::OwnDevice(name) => name.clone(),
        Recipient::Group(name) => messages.share_group.replace("{}", name),
    }
}

/// Les adresses à donner, chacune seule sur sa ligne ou en tête : faciles à copier.
pub fn addresses(share: &Share, messages: &Messages) -> impl Iterator<Item = String> {
    let by_name = share.by_name.iter();
    let by_name = by_name.map(|url| format!("{url}  ({})", messages.share_by_name));
    share.urls.iter().cloned().chain(by_name)
}

/// Une page partagée seule n'a ni ses images, ni ses styles : ils sont dans d'autres fichiers.
pub fn warning<'a>(share: &Share, messages: &'a Messages) -> Option<&'a str> {
    let name = name(share).to_lowercase();
    let is_page = [".html", ".htm", ".xhtml"]
        .iter()
        .any(|end| name.ends_with(end));
    (is_page && !share.is_folder).then_some(messages.share_page_alone)
}

pub fn list(json: bool, messages: &Messages) -> Result<String, String> {
    let shares = fetch(messages)?;
    if json {
        return Ok(serde_json::to_string(&shares).expect("shares are always valid JSON"));
    }
    Ok(if shares.is_empty() {
        messages.no_shares.to_owned()
    } else {
        describe(&shares, messages)
    })
}

/// Chaque partage, puis ses adresses.
pub fn describe(shares: &[Share], messages: &Messages) -> String {
    let mut lines = Vec::new();
    for share in shares {
        let mut line = format!(
            "{}. {} → {}, {}",
            share.number,
            share.path,
            with(&share.with, messages),
            describe_time_left(share.seconds_left, messages)
        );
        if !share.active {
            line += &format!(", {}", messages.tui.cut);
        }
        lines.push(line);
        lines.extend(addresses(share, messages).map(|line| format!("   {line}")));
    }
    lines.join("\n")
}

pub fn stop(which: Option<&str>, messages: &Messages) -> Result<String, String> {
    let number = find(&fetch(messages)?, which, messages)?.number;
    apply(Request::ShareStop { number }, messages)
}

pub fn extend(which: Option<&str>, seconds: u64, messages: &Messages) -> Result<String, String> {
    let share = find(&fetch(messages)?, which, messages)?;
    let request = Request::ShareExtend {
        number: share.number,
        seconds,
        opening: Some(share.opening),
    };
    apply(request, messages)
}

fn fetch(messages: &Messages) -> Result<Vec<Share>, String> {
    match ask(&Request::Shares, messages)? {
        Response::Shares(shares) => Ok(shares),
        _ => Err(messages.version_mismatch.to_owned()),
    }
}

/// Le partage de ce numéro, de ce nom ou de ce chemin. Sans précision, il ne doit y en avoir
/// qu'un.
fn find(shares: &[Share], which: Option<&str>, messages: &Messages) -> Result<Share, String> {
    let is_wanted = |share: &&Share| match which {
        None => true,
        Some(which) => match which.parse::<u64>() {
            Ok(number) => share.number == number,
            Err(_) => name(share) == which || share.path == which,
        },
    };
    let found: Vec<&Share> = shares.iter().filter(is_wanted).collect();
    match (&found[..], which) {
        ([share], _) => Ok((*share).clone()),
        ([], None) => Err(messages.no_shares.to_owned()),
        ([], Some(which)) => {
            let which = which.escape_debug().to_string();
            Err(messages.unknown_share.replace("{}", &which))
        }
        (found, _) => {
            let found: Vec<Share> = found.iter().map(|share| (*share).clone()).collect();
            let list = describe(&found, messages);
            Err(format!("{}\n{list}", messages.several_shares))
        }
    }
}

/// Un nom peut être à la fois celui d'un membre et d'un groupe : on ne choisit pas à la place
/// du propriétaire.
fn recipient(status: &Status, with: With, messages: &Messages) -> Result<Recipient, String> {
    let name = match with {
        With::Member(name) => return Ok(Recipient::Member(name)),
        With::Group(name) => return Ok(Recipient::Group(name)),
        With::Name(name) => name,
    };
    let is_group = status.groups.iter().any(|group| group.name == name);
    let mut members = status.groups.iter().flat_map(|group| &group.members);
    let is_member = members.any(|member| member.name == name);
    let mut own = status.own_devices.iter().flatten();
    let own = own.find(|device| device.name.eq_ignore_ascii_case(&name));
    match (is_member, is_group, own) {
        (true, true, _) => Err(messages.share_ambiguous.replace("{}", &name)),
        (true, ..) | (_, true, _) if own.is_some() => {
            Err(messages.share_ambiguous_own.replace("{}", &name))
        }
        (true, ..) => Ok(Recipient::Member(name)),
        (_, true, _) => Ok(Recipient::Group(name)),
        (.., Some(own)) => Ok(Recipient::OwnDevice(own.name.clone())),
        _ if is_own_devices(&name) => Ok(Recipient::OwnDevices),
        _ => {
            let name = name.escape_debug().to_string();
            Err(messages.share_unknown.replace("{}", &name))
        }
    }
}

/// `Mes PC`, `mes-pc`, `Own devices` ou `own-devices`, dans toutes les langues.
fn is_own_devices(name: &str) -> bool {
    ["mes-pc", "own-devices"].contains(&name.to_lowercase().replace(' ', "-").as_str())
}
