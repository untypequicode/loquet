//! Ce qui attend sur un port de ce PC : les services qui y écoutent, et les
//! redirections vers un conteneur, qui n'ont pas toujours de service.

use std::{io, net::IpAddr};

use loquet::{check::Question, protocol::Protocol};
use serde_json::Value;

use crate::{links::run, network::Prefix};

pub struct Listening {
    protocol: Protocol,
    port: u16,
    sockets: Vec<Socket>,
    /// Les règles de redirection de tous les pare-feux de ce PC.
    redirections: Vec<Value>,
}

struct Socket {
    /// Absente pour toutes les adresses, IPv4 et IPv6.
    address: Option<IpAddr>,
    interface: Option<String>,
    /// Le compte qui l'a ouvert.
    account: u32,
}

impl Listening {
    pub fn read(question: &Question) -> io::Result<Self> {
        let Question { protocol, port, .. } = *question;
        let kind = match protocol {
            Protocol::Tcp => "-Hlnte",
            Protocol::Udp => "-Hlnue",
        };
        let sockets = run("ss", &[kind, "sport", "=", &format!(":{port}")])?;
        // Sans le contenu des ensembles, qui peuvent être énormes.
        let rules = run("nft", &["--json", "--terse", "list", "ruleset"])?;
        let mut rules: Value = serde_json::from_slice(&rules.stdout)?;
        let redirections = rules["nftables"]
            .as_array_mut()
            .into_iter()
            .flatten()
            .map(|object| object["rule"].take())
            .filter(is_redirection)
            .collect();
        Ok(Self {
            protocol,
            port,
            sockets: String::from_utf8_lossy(&sockets.stdout)
                .lines()
                .filter_map(Socket::parse)
                .collect(),
            redirections,
        })
    }

    /// Vrai si un service reçoit ce que ce lien apporte à cette adresse de ce PC.
    pub fn hears(&self, link: &str, own: &IpAddr) -> bool {
        self.sockets.iter().any(|socket| {
            let on_link = socket.interface.as_ref().is_none_or(|name| name == link);
            on_link
                && socket.address.is_none_or(|address| {
                    if address.is_unspecified() {
                        address.is_ipv6() == own.is_ipv6()
                    } else {
                        address.to_canonical() == *own
                    }
                })
        })
    }

    /// Vrai si ce compte écoute à chacune de ces adresses, et que personne d'autre ne peut
    /// recevoir ce qui y arrive.
    pub fn is_only_from(&self, account: u32, own: &[IpAddr]) -> bool {
        let is_at = |socket: &Socket, own: &IpAddr| socket.address == Some(*own);
        let is_mine = |socket: &Socket| {
            let is_everywhere = socket
                .address
                .is_none_or(|address| address.to_canonical().is_unspecified());
            let is_here = is_everywhere || own.iter().any(|own| is_at(socket, own));
            !is_here || socket.account == account
        };
        self.sockets.iter().all(is_mine)
            && own
                .iter()
                .all(|own| self.sockets.iter().any(|socket| is_at(socket, own)))
    }

    /// Les adresses où un service écoute.
    pub fn addresses(&self) -> Vec<IpAddr> {
        let sockets = self.sockets.iter();
        let mut addresses: Vec<IpAddr> = sockets.filter_map(|socket| socket.address).collect();
        addresses.sort();
        addresses.dedup();
        addresses
    }

    /// Vrai si une règle peut envoyer ailleurs ce que ce lien apporte à cette adresse.
    /// Une condition que Loquet ne comprend pas compte comme remplie.
    pub fn redirects(&self, link: &str, own: &IpAddr) -> bool {
        self.redirections.iter().any(|rule| {
            let family = if own.is_ipv6() { "ip6" } else { "ip" };
            let mut expressions = rule["expr"].as_array().into_iter().flatten();
            (rule["family"] == family || rule["family"] == "inet")
                && expressions.all(|expression| self.may_match(&expression["match"], link, own))
        })
    }

    fn may_match(&self, condition: &Value, link: &str, own: &IpAddr) -> bool {
        let (left, right) = (&condition["left"], &condition["right"]);
        let payload = &left["payload"];
        let field = (payload["protocol"].as_str(), payload["field"].as_str());
        let protocol = match self.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        let equals = match (left["meta"]["key"].as_str(), field) {
            (Some("iifname"), _) => contains(right, &|name| {
                Some(match name.as_str()?.strip_suffix('*') {
                    Some(start) => link.starts_with(start),
                    None => name == link,
                })
            }),
            (Some("l4proto"), _) | (_, (Some("ip"), Some("protocol"))) => {
                contains(right, &|name| Some(name.as_str()? == protocol))
            }
            (_, (Some(other @ ("tcp" | "udp")), _)) if other != protocol => return false,
            (_, (Some("tcp" | "udp" | "th"), Some("dport"))) => contains(right, &|port| {
                Some(match port["range"].as_array().map(Vec::as_slice) {
                    Some([from, to]) => {
                        (from.as_u64()?..=to.as_u64()?).contains(&u64::from(self.port))
                    }
                    _ => port.as_u64()? == u64::from(self.port),
                })
            }),
            (_, (Some("ip" | "ip6"), Some("daddr"))) => contains(right, &|address| {
                let prefix = &address["prefix"];
                let range = match address.as_str() {
                    Some(address) => address.to_owned(),
                    None => format!("{}/{}", prefix["addr"].as_str()?, prefix["len"]),
                };
                Some(Prefix::parse(&range)?.contains(own))
            }),
            _ => None,
        };
        match condition["op"].as_str() {
            Some("==" | "in") => equals.unwrap_or(true),
            Some("!=") => !equals.unwrap_or(false),
            _ => true,
        }
    }
}

/// Compare chaque élément d'un ensemble, ou la valeur seule. Rien dans le doute.
fn contains(right: &Value, equals: &dyn Fn(&Value) -> Option<bool>) -> Option<bool> {
    let Some(elements) = right["set"].as_array() else {
        return equals(right);
    };
    let found: Option<Vec<bool>> = elements.iter().map(equals).collect();
    Some(found?.contains(&true))
}

fn is_redirection(rule: &Value) -> bool {
    let mut expressions = rule["expr"].as_array().into_iter().flatten();
    expressions.any(|expression| {
        let is_nft = expression.get("dnat").or(expression.get("redirect"));
        // Ce que nft ne sait pas traduire de iptables.
        let xt = expression["xt"]["name"].as_str();
        is_nft.is_some() || matches!(xt, Some("DNAT" | "REDIRECT"))
    })
}

impl Socket {
    /// `LISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:*`, `*:80` ou `[::1]:80`. `[::]:80`
    /// n'écoute qu'en IPv6.
    fn parse(line: &str) -> Option<Self> {
        let (host, _port) = line.split_whitespace().nth(3)?.rsplit_once(':')?;
        let (address, interface) = match host.split_once('%') {
            Some((address, interface)) => (address, Some(interface.to_owned())),
            None => (host, None),
        };
        let address = match address.trim_start_matches('[').trim_end_matches(']') {
            "*" => None,
            address => Some(address.parse().ok()?),
        };
        // Absent pour root.
        let mut words = line.split_whitespace();
        let account = words.find_map(|word| word.strip_prefix("uid:"));
        Some(Self {
            address,
            interface,
            account: account.map_or(Some(0), |account| account.parse().ok())?,
        })
    }
}
