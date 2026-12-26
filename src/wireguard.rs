//! Ce qu'un import garde d'une config WireGuard. Les valeurs sont vérifiées dès leur
//! lecture, dans `loquet` comme dans `loquetd`, qui peut donc les écrire telles quelles.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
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
    /// Les serveurs DNS, pour le tunnel complet seulement.
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    #[serde(default)]
    pub carries: Carries,
}

/// Ce que `AllowedIPs` faisait passer par le lien.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Carries {
    /// Tout Internet en IPv4.
    pub ipv4: bool,
    /// Tout Internet en IPv6.
    pub ipv6: bool,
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

/// Le nom d'un lien importé sans [`LINK_PREFIX`] : celui du groupe de ses membres, s'il n'est
/// pas choisi.
pub fn short_name(link: &str) -> &str {
    link.strip_prefix(LINK_PREFIX).unwrap_or(link)
}

/// Vrai si l'application Android accepte de relier ces deux adresses : privées, différentes, et
/// avec les deux mêmes premiers octets. Voir `Pc.kt`.
pub fn are_neighbors(a: Ipv4Addr, b: Ipv4Addr) -> bool {
    a != b && a.is_private() && a.octets()[..2] == b.octets()[..2]
}

/// Ce qui n'est pas Internet : un fournisseur qui exclut le réseau local ne le cite pas.
const NOT_INTERNET: [(Ipv4Addr, u8); 10] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];

impl Carries {
    /// `ranges` : les plages d'`AllowedIPs`, avec la longueur de leur préfixe.
    pub fn of(ranges: &[(IpAddr, u8)]) -> Self {
        let (mut ipv4, mut ipv6) = (Vec::new(), Vec::new());
        for (address, length) in ranges {
            match address {
                IpAddr::V4(address) => ipv4.push(bounds(address.to_bits().into(), *length, 32)),
                IpAddr::V6(address) => ipv6.push(bounds(address.to_bits(), *length, 128)),
            }
        }
        let special = NOT_INTERNET.iter();
        ipv4.extend(special.map(|(address, length)| bounds(address.to_bits().into(), *length, 32)));
        // Internet n'utilise que cette partie de l'IPv6.
        let internet6 = bounds(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0).to_bits(), 3, 128);
        Self {
            ipv4: covers(ipv4, (0, u32::MAX.into())),
            ipv6: covers(ipv6, internet6),
        }
    }
}

/// La première et la dernière adresse d'une plage.
fn bounds(address: u128, length: u8, bits: u32) -> (u128, u128) {
    let size = bits.saturating_sub(length.into());
    // Décaler de 128 bits est impossible : la plage est alors entière.
    let rest = 1u128.checked_shl(size).map_or(u128::MAX, |size| size - 1);
    (address & !rest, address | rest)
}

/// Vrai si les plages couvrent ensemble tout l'intervalle.
fn covers(mut ranges: Vec<(u128, u128)>, (first, last): (u128, u128)) -> bool {
    ranges.sort_unstable();
    let mut next = first;
    for (from, to) in ranges {
        if from > next {
            return false;
        }
        if to >= last {
            return true;
        }
        next = next.max(to + 1);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carries(ranges: &str) -> (bool, bool) {
        let ranges: Vec<_> = ranges
            .split_whitespace()
            .map(|range| {
                let (address, length) = range.split_once('/').unwrap();
                (address.parse().unwrap(), length.parse().unwrap())
            })
            .collect();
        let Carries { ipv4, ipv6 } = Carries::of(&ranges);
        (ipv4, ipv6)
    }

    #[test]
    fn whole_internet() {
        assert_eq!(carries("0.0.0.0/0 ::/0"), (true, true));
        assert_eq!(carries("0.0.0.0/1 128.0.0.0/1"), (true, false));
        assert_eq!(carries("::/1 8000::/1"), (false, true));
        assert_eq!(carries("2000::/3"), (false, true));
        assert_eq!(carries(""), (false, false));
        assert_eq!(carries("10.0.0.0/8 fd00::/8"), (false, false));
        assert_eq!(carries("0.0.0.0/1 192.168.0.0/16"), (false, false));
        assert_eq!(carries("0.0.0.0/2 128.0.0.0/1"), (false, false));
        // Tout, sauf le réseau local, comme l'écrivent des fournisseurs.
        let without_lan = "0.0.0.0/5 8.0.0.0/7 11.0.0.0/8 12.0.0.0/6 16.0.0.0/4 32.0.0.0/3 \
            64.0.0.0/2 128.0.0.0/3 160.0.0.0/5 168.0.0.0/6 172.0.0.0/12 172.32.0.0/11 \
            172.64.0.0/10 172.128.0.0/9 173.0.0.0/8 174.0.0.0/7 176.0.0.0/4 192.0.0.0/9 \
            192.128.0.0/11 192.160.0.0/13 192.169.0.0/16 192.170.0.0/15 192.172.0.0/14 \
            192.176.0.0/12 192.192.0.0/10 193.0.0.0/8 194.0.0.0/7 196.0.0.0/6 200.0.0.0/5 \
            208.0.0.0/4";
        assert_eq!(carries(without_lan), (true, false));
    }
}
