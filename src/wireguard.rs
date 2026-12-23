//! Ce qu'un import garde d'une config WireGuard. Les valeurs sont vérifiées dès leur
//! lecture, dans `loquet` comme dans `loquetd`, qui peut donc les écrire telles quelles.

use std::{
    fmt,
    net::{IpAddr, Ipv6Addr},
};

use serde::{Deserialize, Serialize};

/// Le début du nom d'interface des liens importés. Le pare-feu bloque d'avance toutes
/// les interfaces de ce nom : voir `nix/filter.nix`.
pub const LINK_PREFIX: &str = "lq-";

/// Un nom d'interface fait 15 caractères au plus.
const MAX_LINK_NAME: usize = 15 - LINK_PREFIX.len();

#[derive(Debug, Serialize, Deserialize)]
pub struct WireguardConfig {
    pub private_key: SecretKey,
    /// Les adresses de ce PC.
    pub addresses: Vec<IpAddr>,
    pub mtu: Option<Mtu>,
    pub server_key: Key,
    pub preshared_key: Option<SecretKey>,
    pub endpoint: Endpoint,
}

/// Une clé publique.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Key(String);

/// Une clé qui ne s'affiche pas, même dans un message de débogage.
#[derive(Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct SecretKey(String);

/// `serveur:port`, avec un nom, une IPv4 ou une IPv6 entre crochets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Endpoint(String);

/// Au moins le minimum d'IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "u16")]
pub struct Mtu(u16);

/// Ne répète pas la valeur refusée : ce peut être une clé mal placée.
#[derive(Debug)]
pub struct Invalid;

impl fmt::Display for Invalid {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("invalid value")
    }
}

impl TryFrom<String> for Key {
    type Error = Invalid;

    fn try_from(text: String) -> Result<Self, Invalid> {
        is_key(&text).then_some(Self(text)).ok_or(Invalid)
    }
}

impl TryFrom<String> for SecretKey {
    type Error = Invalid;

    fn try_from(text: String) -> Result<Self, Invalid> {
        is_key(&text).then_some(Self(text)).ok_or(Invalid)
    }
}

impl TryFrom<String> for Endpoint {
    type Error = Invalid;

    fn try_from(text: String) -> Result<Self, Invalid> {
        is_endpoint(&text).then_some(Self(text)).ok_or(Invalid)
    }
}

impl TryFrom<u16> for Mtu {
    type Error = Invalid;

    fn try_from(mtu: u16) -> Result<Self, Invalid> {
        (mtu >= 1280).then_some(Self(mtu)).ok_or(Invalid)
    }
}

impl SecretKey {
    /// À n'écrire que dans ce qui va être chiffré.
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("SecretKey")
    }
}

impl fmt::Display for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Display for Mtu {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// 32 octets en base64, comme `wg` l'exige.
fn is_key(text: &str) -> bool {
    let Some(digits) = text.strip_suffix('=') else {
        return false;
    };
    digits.len() == 43
        && digits
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b))
        // Le dernier ne porte que 4 bits.
        && digits.ends_with(|c| "AEIMQUYcgkosw048".contains(c))
}

fn is_endpoint(text: &str) -> bool {
    let Some((host, port)) = text.rsplit_once(':') else {
        return false;
    };
    let is_host = match host.strip_prefix('[') {
        Some(address) => address
            .strip_suffix(']')
            .is_some_and(|address| address.parse::<Ipv6Addr>().is_ok()),
        None => {
            (1..=253).contains(&host.len())
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
        }
    };
    is_host && port.parse::<u16>().is_ok_and(|port| port != 0)
}

/// Le nom d'interface d'un lien importé, à partir du nom choisi, avec ou sans
/// [`LINK_PREFIX`].
pub fn link_name(name: &str) -> Option<String> {
    let name = name.strip_prefix(LINK_PREFIX).unwrap_or(name);
    let is_valid = (1..=MAX_LINK_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
    is_valid.then(|| format!("{LINK_PREFIX}{name}"))
}
