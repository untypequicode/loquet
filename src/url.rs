//! Les adresses à ouvrir dans un navigateur.

use std::{fmt::Write as _, net::IpAddr};

/// Un nom de fichier dans une adresse. Tout ce qui pourrait y avoir un autre sens est encodé.
pub fn encode(name: &[u8]) -> String {
    let mut text = String::new();
    for byte in name {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(byte) {
            text.push(char::from(*byte));
        } else {
            _ = write!(text, "%{byte:02X}");
        }
    }
    text
}

/// L'inverse, ou rien si l'encodage est faux.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, after @ ..] = rest {
        rest = after;
        if *first != b'%' {
            bytes.push(*first);
            continue;
        }
        let [high, low, after @ ..] = rest else {
            return None;
        };
        let digit = |byte: u8| char::from(byte).to_digit(16);
        bytes.push((digit(*high)? * 16 + digit(*low)?) as u8);
        rest = after;
    }
    Some(bytes)
}

/// `host` : une adresse IPv6 entre crochets. `file` : le fichier partagé seul.
pub fn of(host: &str, port: u16, file: Option<&str>) -> String {
    let file = file.map(|name| encode(name.as_bytes()));
    format!("http://{host}:{port}/{}", file.unwrap_or_default())
}

pub fn host(address: &IpAddr) -> String {
    match address {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{address}]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_survive_an_address() {
        for name in ["été à la mer.jpg", "100 % \"vrai\" <b>#?&.html", "a\\b;c"] {
            let encoded = encode(name.as_bytes());
            assert!(encoded.is_ascii() && !encoded.contains(['/', '"', '<', ' ', '#', '?']));
            assert_eq!(decode(&encoded).unwrap(), name.as_bytes());
        }
        for wrong in ["%", "%4", "%zz", "%+1", "a%2"] {
            assert_eq!(decode(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn an_ipv6_address_is_between_brackets() {
        let address = "fd90::2".parse().unwrap();
        let url = of(&host(&address), 8000, Some("a b.html"));
        assert_eq!(url, "http://[fd90::2]:8000/a%20b.html");
    }
}
