//! La page des membres : ce que ce PC ouvre à celui qui la demande, et le temps qui reste.
//!
//! systemd lance ce programme pour chaque connexion, sous un compte qui ne peut rien demander
//! d'autre à `loquetd`. Voir l'ADR 14.

use std::{
    io,
    net::{IpAddr, TcpStream},
    os::fd::AsFd as _,
};

use loquet::{
    protocol::{MemberAccess, MemberView, Protocol, Request, Response},
    url,
};
use serde::Serialize;

use super::{
    http::{self, Head, Method},
    page,
    server::{Answer, ask, finish, read_head},
    text::{ENGLISH, FRENCH, Texts},
};
use crate::{describe_time_left, messages};

/// Pour l'application Android.
const JSON: &str = "/loquet.json";

/// Les ports qu'un navigateur sait sûrement ouvrir, même quand un service les nomme.
const WEB: [u16; 4] = [80, 443, 8080, 8443];

pub fn run() -> Result<(), String> {
    serve().map_err(|error| error.to_string())
}

fn serve() -> io::Result<()> {
    // La connexion, donnée par systemd.
    let stream = TcpStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let own = stream.local_addr()?.ip().to_canonical();
    let peer = stream.peer_addr()?.ip().to_canonical();
    // Rien à dire à un inconnu, pas même une erreur.
    let Response::MemberPage(view) = ask(&Request::MemberPage { from: peer, own })? else {
        return Ok(());
    };
    let head = match read_head(&stream, &mut Vec::new())? {
        Some(Ok(text)) => http::parse(&text),
        Some(Err(status)) => Err(status),
        None => return Ok(()),
    };
    let (answer, is_head) = match &head {
        Ok(head) => (answer(head, own, &view), head.method == Some(Method::Head)),
        Err(status) => (Answer::error(*status, ENGLISH.bad_request, &ENGLISH), false),
    };
    answer.send(&stream, is_head, false)?;
    finish(&stream)
}

fn answer(head: &Head, own: IpAddr, view: &MemberView) -> Answer {
    let texts = match http::prefers_french(&head.accept_language) {
        true => &FRENCH,
        false => &ENGLISH,
    };
    // Une page piégée ne doit pas pouvoir lire celle-ci sous son propre nom.
    if let Some(host) = &head.host
        && !http::is_for_this_pc(host, own, None)
    {
        let (title, text) = texts.wrong_host;
        let text = text.replace("{}", &format!("http://{}", url::host(&own)));
        return Answer::error(421, (title, &text), texts);
    }
    if head.method.is_none() {
        let mut answer = Answer::error(405, texts.not_allowed, texts);
        answer.set("Allow", "GET, HEAD");
        return answer;
    }
    match head.target.as_str() {
        "/" => Answer::page(200, page(view, own, texts)),
        JSON => Answer::json(&Announced::new(view, own)),
        _ => Answer::error(404, texts.nothing_here, texts),
    }
}

/// Ce que lit l'application. Seulement ce que montre la page.
#[derive(Serialize)]
struct Announced<'a> {
    pc: &'a str,
    open: Vec<Open<'a>>,
    shares: Vec<Shared<'a>>,
}

#[derive(Serialize)]
struct Open<'a> {
    service: Option<&'a str>,
    protocol: Protocol,
    from: u16,
    to: u16,
    /// Absent si un navigateur n'y peut rien.
    url: Option<String>,
    /// Absent si c'est sans limite.
    seconds_left: Option<u64>,
}

#[derive(Serialize)]
struct Shared<'a> {
    name: &'a str,
    is_folder: bool,
    url: String,
    seconds_left: u64,
}

impl<'a> Announced<'a> {
    fn new(view: &'a MemberView, own: IpAddr) -> Self {
        let open = view.open.iter().map(|access| Open {
            service: access.service.as_deref(),
            protocol: access.protocol,
            from: access.ports.from,
            to: access.ports.to,
            url: web(access, own),
            seconds_left: access.seconds_left,
        });
        let shares = view.shares.iter().map(|share| Shared {
            name: super::name(share),
            is_folder: share.is_folder,
            url: url::of(
                &url::host(&own),
                share.port,
                (!share.is_folder).then(|| super::name(share)),
            ),
            seconds_left: share.seconds_left,
        });
        Self {
            pc: &view.pc,
            open: open.collect(),
            shares: shares.collect(),
        }
    }
}

/// Un seul port TCP, sans nom de service ou connu des navigateurs : sans doute un site.
fn web(access: &MemberAccess, own: IpAddr) -> Option<String> {
    let port = access.ports.from;
    let is_site = access.protocol == Protocol::Tcp
        && port == access.ports.to
        && (access.service.is_none() || WEB.contains(&port));
    let scheme = if [443, 8443].contains(&port) {
        "https"
    } else {
        "http"
    };
    is_site.then(|| format!("{scheme}://{}:{port}/", url::host(&own)))
}

fn page(view: &MemberView, own: IpAddr, texts: &Texts) -> String {
    let announced = Announced::new(view, own);
    let messages = messages::in_language(texts.language);
    let host = url::host(&own);
    let open = announced.open.iter().map(|open| {
        let ports = match open.from == open.to {
            true => format!("{host}:{}", open.from),
            false => format!("{host}:{}-{}", open.from, open.to),
        };
        let protocol = match open.protocol {
            Protocol::Tcp => "",
            Protocol::Udp => " (UDP)",
        };
        let name = match open.service {
            Some(service) => format!("{service} · {ports}{protocol}"),
            None => format!("{ports}{protocol}"),
        };
        let left = match open.seconds_left {
            Some(seconds) => describe_time_left(seconds, messages),
            None => texts.no_limit.to_owned(),
        };
        (name, open.url.clone(), left)
    });
    let shares = announced.shares.iter().map(|share| {
        let slash = if share.is_folder { "/" } else { "" };
        let left = describe_time_left(share.seconds_left, messages);
        (
            format!("{}{slash}", share.name),
            Some(share.url.clone()),
            left,
        )
    });
    page::member(&view.pc, &shares.chain(open).collect::<Vec<_>>(), texts)
}

#[cfg(test)]
mod tests {
    use loquet::protocol::PortRange;

    use super::*;

    fn access(service: Option<&str>, protocol: Protocol, from: u16, to: u16) -> MemberAccess {
        MemberAccess {
            service: service.map(str::to_owned),
            protocol,
            ports: PortRange { from, to },
            seconds_left: Some(60),
        }
    }

    #[test]
    fn only_a_likely_site_gets_a_link() {
        let own = "10.90.0.2".parse().unwrap();
        let link = |service, protocol, from, to| web(&access(service, protocol, from, to), own);
        let site = link(None, Protocol::Tcp, 3000, 3000);
        assert_eq!(site.as_deref(), Some("http://10.90.0.2:3000/"));
        let safe = link(Some("HTTPS"), Protocol::Tcp, 443, 443);
        assert_eq!(safe.as_deref(), Some("https://10.90.0.2:443/"));
        assert_eq!(link(Some("Minecraft"), Protocol::Tcp, 25565, 25565), None);
        assert_eq!(link(None, Protocol::Udp, 80, 80), None);
        assert_eq!(link(None, Protocol::Tcp, 80, 81), None);
    }

    #[test]
    fn the_page_only_shows_text() {
        let view = MemberView {
            pc: "<pc>".to_owned(),
            open: vec![access(Some("<b>Jeu"), Protocol::Udp, 1, 2)],
            shares: Vec::new(),
        };
        let own = "fd90::2".parse().unwrap();
        let page = page(&view, own, &FRENCH);
        assert!(!page.contains("<b>") && !page.contains("<pc>"));
        assert!(
            page.contains("&lt;b&gt;Jeu · [fd90::2]:1-2 (UDP)"),
            "{page}"
        );
        assert!(page.contains("encore 1 min"));
        let json = serde_json::to_string(&Announced::new(&view, own)).unwrap();
        assert!(
            json.contains("\"protocol\":\"udp\"") && json.contains("\"url\":null"),
            "{json}"
        );
    }
}
