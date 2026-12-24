//! Lire une demande HTTP/1.1 : seulement ce qu'il faut pour servir des fichiers. Tout ce qui
//! arrive ici vient de quelqu'un d'autre, ou d'une page piégée dans son navigateur.

use std::net::IpAddr;

use loquet::url;

/// La plus longue demande acceptée, en-têtes compris.
pub const MAX_HEAD: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Method {
    Get,
    Head,
}

#[derive(Debug, Default, PartialEq)]
pub struct Head {
    /// Absente si elle n'est pas permise.
    pub method: Option<Method>,
    /// Le chemin et la suite, tels qu'ils sont écrits.
    pub target: String,
    pub host: Option<String>,
    pub keeps_alive: bool,
    /// Un contenu suit, que personne ne lira.
    pub has_body: bool,
    pub range: Option<String>,
    pub if_range: Option<String>,
    pub if_none_match: Option<String>,
    pub if_modified_since: Option<String>,
    pub accept_language: String,
}

/// Le code à répondre.
pub type Status = u16;

/// `text` : la demande, sans la ligne vide qui la finit.
pub fn parse(text: &[u8]) -> Result<Head, Status> {
    // Un caractère de contrôle n'a rien à faire là, et un retour à la ligne seul non plus.
    let lines = std::str::from_utf8(text).map_err(|_| 400u16)?.split("\r\n");
    let mut lines = lines.map(|line| {
        let is_clean = !line.chars().any(|c| c.is_control() && c != '\t');
        if is_clean { Ok(line) } else { Err(()) }
    });
    let first = lines.next().ok_or(400u16)?.map_err(|()| 400u16)?;
    let [method, target, version] = first.split(' ').collect::<Vec<_>>()[..] else {
        return Err(400);
    };
    let is_recent = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ if version.starts_with("HTTP/") => return Err(505),
        _ => return Err(400),
    };
    let mut head = Head {
        method: match method {
            "GET" => Some(Method::Get),
            "HEAD" => Some(Method::Head),
            _ if !method.is_empty() && method.bytes().all(is_token) => None,
            _ => return Err(400),
        },
        keeps_alive: is_recent,
        ..Head::default()
    };
    for line in lines {
        let (name, value) = line.map_err(|()| 400u16)?.split_once(':').ok_or(400u16)?;
        // Une espace avant les deux-points, ou en début de ligne, sert surtout à tromper.
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err(400);
        }
        let value = value.trim_matches([' ', '\t']).to_owned();
        match name.to_ascii_lowercase().as_str() {
            "host" if head.host.is_some() => return Err(400),
            "host" => head.host = Some(value),
            "connection" => {
                let mut words = value.split(',');
                if words.any(|word| word.trim().eq_ignore_ascii_case("close")) {
                    head.keeps_alive = false;
                }
            }
            "content-length" => head.has_body |= value != "0",
            "transfer-encoding" => head.has_body = true,
            "range" => head.range = Some(value),
            "if-range" => head.if_range = Some(value),
            "if-none-match" => head.if_none_match = Some(value),
            "if-modified-since" => head.if_modified_since = Some(value),
            "accept-language" => head.accept_language = value,
            _ => {}
        }
    }
    // Une adresse entière est permise, et l'emporte alors sur `Host`.
    match target.strip_prefix("http://") {
        Some(rest) => {
            let end = rest.find(['/', '?']).unwrap_or(rest.len());
            head.host = Some(rest[..end].to_owned());
            head.target = match &rest[end..] {
                rest if rest.starts_with('/') => rest.to_owned(),
                rest => format!("/{rest}"),
            };
        }
        None if target.starts_with('/') => target.clone_into(&mut head.target),
        None => return Err(400),
    }
    if is_recent && head.host.is_none() {
        return Err(400);
    }
    Ok(head)
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Vrai si la demande vise bien ce PC. Une page piégée peut faire mener son propre nom de
/// domaine à cette adresse, et lire alors les réponses comme les siennes. Elle ne peut pas le
/// faire avec une adresse. Un nom sans point est accepté, car l'ami choisit celui qu'il donne à
/// ce PC. Avec un point, seul `tailscale_name`, celui que Tailscale donne à ce PC, l'est.
pub fn is_for_this_pc(host: &str, own: IpAddr, tailscale_name: Option<&str>) -> bool {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
        _ => host,
    };
    let bare = name
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'));
    if let Ok(address) = bare.unwrap_or(name).parse::<IpAddr>() {
        return address.to_canonical() == own;
    }
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let is_written_well = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    !name.is_empty()
        && name.chars().all(is_written_well)
        && (!name.contains('.') || Some(name.as_str()) == tailscale_name)
}

/// Les morceaux d'un chemin, décodés.
#[derive(Debug, Default, PartialEq)]
pub struct Path {
    pub parts: Vec<String>,
    /// Le chemin finit par « / » : c'est un dossier.
    pub is_folder: bool,
}

/// Rien si ce chemin ne peut mener à rien de partagé : il remonte, vise un fichier caché, ou
/// cache une séparation dans un nom.
pub fn path(target: &str) -> Option<Path> {
    let path = target.split(['?', '#']).next()?.strip_prefix('/')?;
    let mut path = Path {
        parts: path
            .split('/')
            .map(|part| String::from_utf8(url::decode(part)?).ok())
            .collect::<Option<_>>()?,
        is_folder: false,
    };
    if path.parts.last().is_some_and(String::is_empty) {
        path.parts.pop();
        path.is_folder = true;
    }
    path.parts
        .iter()
        .all(|part| is_visible(part))
        .then_some(path)
}

/// Faux pour « . », « .. », et tout ce qui est caché.
pub fn is_visible(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('.') && !name.contains(['/', '\0'])
}

#[derive(Debug, PartialEq)]
pub enum Part {
    Whole,
    /// Le début, et la longueur.
    Some(u64, u64),
    /// Rien de ce fichier n'est là.
    Outside,
}

/// Une seule plage : pour plusieurs, ou une plage mal écrite, tout est envoyé.
pub fn range(value: Option<&str>, size: u64) -> Part {
    let Some(value) = value.and_then(|value| value.strip_prefix("bytes=")) else {
        return Part::Whole;
    };
    let number = |text: &str| {
        let is_number = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        // Trop grand pour être lu, il est surtout après la fin.
        is_number.then(|| text.parse().unwrap_or(u64::MAX))
    };
    let Some((from, to)) = value.trim().split_once('-') else {
        return Part::Whole;
    };
    let (from, to) = match (number(from), number(to)) {
        (Some(from), None) if to.is_empty() => (from, u64::MAX),
        (Some(from), Some(to)) if from <= to => (from, to),
        // Les derniers octets.
        (None, Some(0)) if from.is_empty() => return Part::Outside,
        (None, Some(last)) if from.is_empty() => (size.saturating_sub(last), u64::MAX),
        _ => return Part::Whole,
    };
    if from >= size {
        return Part::Outside;
    }
    Part::Some(from, to.min(size - 1) - from + 1)
}

/// Vrai si le navigateur préfère le français à l'anglais.
pub fn prefers_french(accept_language: &str) -> bool {
    let weight = |wanted: &str| {
        accept_language
            .split(',')
            .filter_map(|item| {
                let mut words = item.split(';').map(str::trim);
                let language = words.next()?.split('-').next()?;
                let weight = words.find_map(|word| word.strip_prefix("q="));
                let weight = weight.map_or(Some(1.0), |weight| weight.parse::<f32>().ok())?;
                language.eq_ignore_ascii_case(wanted).then_some(weight)
            })
            .fold(0.0, f32::max)
    };
    weight("fr") > weight("en")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(target: &str) -> Result<Head, Status> {
        parse(format!("GET {target} HTTP/1.1\r\nHost: 10.90.0.2:8000").as_bytes())
    }

    #[test]
    fn a_browser_is_understood() {
        let head = parse(
            b"GET /a%20b.html?x=1 HTTP/1.1\r\nhost: pc:8000\r\nRANGE:bytes=5-\r\n\
              If-Range: \"abc\"\r\nAccept-Language: fr-FR,fr;q=0.8,en;q=0.5\r\nX-Other: \t a:b ",
        );
        let head = head.unwrap();
        assert_eq!(head.method, Some(Method::Get));
        assert_eq!(head.target, "/a%20b.html?x=1");
        assert_eq!(head.host.as_deref(), Some("pc:8000"));
        assert_eq!(head.range.as_deref(), Some("bytes=5-"));
        assert_eq!(head.if_range.as_deref(), Some("\"abc\""));
        assert!(head.keeps_alive && !head.has_body);
        assert!(prefers_french(&head.accept_language));
        assert!(!prefers_french("en, fr;q=0.9"));
        assert!(!prefers_french("de"));
    }

    #[test]
    fn a_connection_lasts_only_when_both_agree() {
        let head = parse(b"HEAD / HTTP/1.0").unwrap();
        assert!(head.method == Some(Method::Head) && !head.keeps_alive);
        let head = parse(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: x, Close").unwrap();
        assert!(!head.keeps_alive);
        let head = parse(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5").unwrap();
        assert!(head.method.is_none() && head.has_body);
    }

    #[test]
    fn what_is_written_wrong_is_refused() {
        for wrong in [
            &b""[..],
            b"GET /",
            b"GET  / HTTP/1.1\r\nHost: a",
            b"GET / HTTP/1.1",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b",
            b"GET / HTTP/1.1\r\nHost : a",
            b"GET / HTTP/1.1\r\nHost: a\r\n folded",
            b"GET / HTTP/1.1\r\nHost: a\nX: b",
            b"GET / HTTP/1.1\r\nHost: a\0",
            b"GET /\xff HTTP/1.1\r\nHost: a",
            b"GET a HTTP/1.1\r\nHost: a",
            b"GET * HTTP/1.1\r\nHost: a",
            b"G\"T / HTTP/1.1\r\nHost: a",
            b"GET / FTP/1.1",
        ] {
            let shown = String::from_utf8_lossy(wrong);
            assert_eq!(parse(wrong), Err(400), "{shown:?}");
        }
        assert_eq!(parse(b"GET / HTTP/2.0\r\nHost: a"), Err(505));
    }

    #[test]
    fn a_whole_address_gives_its_host() {
        let head = target("http://evil.example/x").unwrap();
        assert_eq!(head.host.as_deref(), Some("evil.example"));
        assert_eq!(head.target, "/x");
        assert_eq!(target("http://pc?x").unwrap().target, "/?x");
    }

    #[test]
    fn a_domain_led_here_is_refused() {
        let own = "10.90.0.2".parse().unwrap();
        let is_for_this_pc = |host, own| is_for_this_pc(host, own, Some("pc.tail1.ts.net"));
        for host in [
            "10.90.0.2:8000",
            "10.90.0.2",
            "mon-pc:8000",
            "pc.",
            "PC.tail1.ts.net:8000",
        ] {
            assert!(is_for_this_pc(host, own), "{host}");
        }
        for host in [
            "evil.example",
            "evil.example:8000",
            "10.90.0.3:8000",
            "[::1]:8000",
            "ts.net.evil.example",
            "evil.tail1.ts.net",
            "pc.tail2.ts.net",
            "",
            ":8000",
            "a b",
            "x@y",
        ] {
            assert!(!is_for_this_pc(host, own), "{host}");
        }
        let own = "fd90::2".parse().unwrap();
        assert!(is_for_this_pc("[fd90::2]:8000", own));
        assert!(!is_for_this_pc("[fd90::3]:8000", own));
    }

    #[test]
    fn a_path_never_goes_up_nor_shows_what_is_hidden() {
        let parts = |target| path(target).map(|path| (path.parts.join("|"), path.is_folder));
        assert_eq!(parts("/"), Some((String::new(), true)));
        assert_eq!(parts("/a/b%20c?../x"), Some(("a|b c".to_owned(), false)));
        assert_eq!(parts("/%C3%A9t%C3%A9/"), Some(("été".to_owned(), true)));
        for wrong in [
            "/..",
            "/../etc/passwd",
            "/a/../b",
            "/%2e%2e/x",
            "/.%2e/x",
            "/%2E%2E%2Fx",
            "/a%2fb",
            "/a/..%2f..%2fetc",
            "//etc/passwd",
            "/a//b",
            "/./a",
            "/.env",
            "/.git/config",
            "/a/.git/config",
            "/%2egit/",
            "/a%00b",
            "/%",
            "/%zz",
            "/%ff",
        ] {
            assert_eq!(parts(wrong), None, "{wrong}");
        }
        // Ici, « \ » et les encodages doubles ne sont que des lettres.
        assert_eq!(parts("/..\\x"), None);
        assert_eq!(parts("/%252e%252e/x"), Some(("%2e%2e|x".to_owned(), false)));
    }

    #[test]
    fn a_range_stays_in_the_file() {
        let part = |value| range(Some(value), 100);
        assert_eq!(range(None, 100), Part::Whole);
        assert_eq!(part("bytes=0-9"), Part::Some(0, 10));
        assert_eq!(part("bytes=90-"), Part::Some(90, 10));
        assert_eq!(part("bytes=90-500"), Part::Some(90, 10));
        assert_eq!(part("bytes=99-99"), Part::Some(99, 1));
        assert_eq!(part("bytes=-10"), Part::Some(90, 10));
        assert_eq!(part("bytes=-1000"), Part::Some(0, 100));
        assert_eq!(part("bytes=0-99999999999999999999999"), Part::Some(0, 100));
        for outside in [
            "bytes=100-",
            "bytes=100-200",
            "bytes=-0",
            "bytes=99999999999999999999999-",
        ] {
            assert_eq!(part(outside), Part::Outside, "{outside}");
        }
        for ignored in [
            "bytes=9-0",
            "bytes=",
            "bytes=-",
            "bytes=a-b",
            "bytes=0-1,5-6",
            "lines=0-1",
            "bytes=+1-2",
            "bytes= 1 - 2",
        ] {
            assert_eq!(part(ignored), Part::Whole, "{ignored}");
        }
        assert_eq!(range(Some("bytes=0-"), 0), Part::Outside);
        assert_eq!(range(Some("bytes=-5"), 0), Part::Outside);
    }
}
