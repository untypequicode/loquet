//! Le code d'une invitation, à donner à une seule personne : où est le relais, qui invite, et
//! le secret qui les relie.

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};

use crate::{Key, Secret};

/// Se reconnaît, et change avec le format.
const PREFIX: &str = "loquet1-";

/// Une faute de frappe est vue tout de suite. Contre quelqu'un, c'est le secret qui protège.
const CHECKSUM: usize = 4;

const MAX_NAME: usize = 63;
const MAX_ENDPOINT: usize = 260;

/// Un code plus long n'est pas lu.
pub const MAX_CODE: usize = 800;

#[derive(Debug, Clone, PartialEq)]
pub struct Invitation {
    pub relay: Key,
    /// `serveur:port`.
    pub endpoint: String,
    /// L'adresse du relais sur le lien, dont les autres ont les deux mêmes premiers octets.
    pub control: Ipv4Addr,
    /// L'adresse réservée à la personne invitée. Absente si elle doit déjà être sur le relais.
    pub address: Option<Ipv4Addr>,
    /// En secondes depuis 1970.
    pub expires: u64,
    pub secret: Secret,
    /// Absent si l'invitation vient du relais lui-même.
    pub inviter: Option<Inviter>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Inviter {
    pub key: Key,
    pub address: Ipv4Addr,
    /// Le nom de son PC, à vérifier avant de s'en servir.
    pub name: String,
}

/// Ne répète pas le code : il contient un secret.
#[derive(Debug, PartialEq)]
pub struct InvalidCode;

impl fmt::Display for InvalidCode {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("invalid invitation code")
    }
}

impl Invitation {
    pub fn code(&self) -> String {
        let mut bytes = Vec::new();
        bytes.extend(self.relay.0);
        bytes.extend(self.control.octets());
        bytes.extend(self.address.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
        bytes.extend(self.expires.to_be_bytes());
        bytes.extend(self.secret.bytes());
        let endpoint = self.endpoint.as_bytes();
        bytes.extend((endpoint.len() as u16).to_be_bytes());
        bytes.extend(endpoint);
        if let Some(inviter) = &self.inviter {
            bytes.extend(inviter.key.0);
            bytes.extend(inviter.address.octets());
            bytes.extend(inviter.name.as_bytes());
        }
        let checksum = Sha256::digest(&bytes);
        bytes.extend(&checksum[..CHECKSUM]);
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn parse(code: &str) -> Result<Self, InvalidCode> {
        Self::read(code).ok_or(InvalidCode)
    }

    fn read(code: &str) -> Option<Self> {
        let code = code.trim();
        if code.len() > MAX_CODE {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(code.strip_prefix(PREFIX)?).ok()?;
        let (content, checksum) = bytes.split_at_checked(bytes.len().checked_sub(CHECKSUM)?)?;
        if Sha256::digest(content)[..CHECKSUM] != *checksum {
            return None;
        }

        let mut rest = Reader(content);
        let relay = Key::from_bytes(rest.take()?)?;
        let control = Ipv4Addr::from(rest.take::<4>()?);
        let address = Ipv4Addr::from(rest.take::<4>()?);
        let expires = u64::from_be_bytes(rest.take()?);
        let secret = Secret::from_bytes(rest.take()?);
        let length = usize::from(u16::from_be_bytes(rest.take()?));
        let endpoint = str::from_utf8(rest.take_slice(length)?).ok()?.to_owned();
        let inviter = match rest.0 {
            [] => None,
            _ => Some(Inviter {
                key: Key::from_bytes(rest.take()?)?,
                address: rest.take::<4>()?.into(),
                name: str::from_utf8(rest.0).ok()?.to_owned(),
            }),
        };

        let addresses = [
            (!address.is_unspecified()).then_some(address),
            inviter.as_ref().map(|inviter| inviter.address),
        ];
        let is_sound = is_endpoint(&endpoint)
            && control.is_private()
            && addresses
                .into_iter()
                .flatten()
                .all(|address| is_neighbor(control, address))
            && inviter.as_ref().is_none_or(|inviter| {
                inviter.key != relay
                    && Some(inviter.address) != addresses[0]
                    && inviter.name.len() <= MAX_NAME
                    && !inviter.name.chars().any(char::is_control)
            });
        is_sound.then_some(Self {
            relay,
            endpoint,
            control,
            address: addresses[0],
            expires,
            secret,
            inviter,
        })
    }
}

/// Vrai si le relais peut donner cette adresse à un PC.
pub fn is_neighbor(control: Ipv4Addr, address: Ipv4Addr) -> bool {
    let ([a, b, ..], [c, d, e, f]) = (control.octets(), address.octets());
    (a, b) == (c, d) && address != control && (e, f) != (0, 0) && (e, f) != (255, 255)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take_slice(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take_slice(N)?.try_into().ok()
    }
}

/// `serveur:port`, avec un nom, une IPv4 ou une IPv6 entre crochets.
pub fn is_endpoint(text: &str) -> bool {
    let Some((host, port)) = text.rsplit_once(':') else {
        return false;
    };
    let is_host = match host.strip_prefix('[') {
        Some(address) => address
            .strip_suffix(']')
            .is_some_and(|address| address.parse::<Ipv6Addr>().is_ok()),
        None => {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
        }
    };
    text.len() <= MAX_ENDPOINT && is_host && port.parse::<u16>().is_ok_and(|port| port != 0)
}
