//! Une clé publique WireGuard, et ce qu'elle permet de reconnaître dans un paquet.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use blake2::{
    Blake2s256, Blake2sMac,
    digest::{Digest as _, FixedOutput as _, KeyInit as _, Update as _, consts::U16},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Key(pub [u8; 32]);

/// Ne répète pas la valeur refusée : ce peut être une clé privée mal placée.
#[derive(Debug)]
pub struct InvalidKey;

impl fmt::Display for InvalidKey {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("invalid key")
    }
}

impl TryFrom<String> for Key {
    type Error = InvalidKey;

    fn try_from(text: String) -> Result<Self, InvalidKey> {
        let bytes = STANDARD.decode(text).map_err(|_| InvalidKey)?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| InvalidKey)?;
        (bytes != [0; 32]).then_some(Self(bytes)).ok_or(InvalidKey)
    }
}

impl From<Key> for String {
    fn from(key: Key) -> Self {
        key.to_string()
    }
}

impl fmt::Display for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(&STANDARD.encode(self.0))
    }
}

/// De quoi reconnaître les poignées de main destinées à une clé : `mac1` se calcule avec
/// la seule clé publique du destinataire.
#[derive(Clone, Copy)]
pub struct Mac1(blake2::digest::Output<Blake2s256>);

/// `mac1` puis `mac2`, à la fin du message.
const MACS: usize = 32;

impl Mac1 {
    pub fn of(key: &Key) -> Self {
        let hash = Blake2s256::new();
        Self(
            hash.chain_update(b"mac1----")
                .chain_update(key.0)
                .finalize(),
        )
    }

    /// Vrai si cette poignée de main s'adresse à la clé.
    pub fn matches(&self, handshake: &[u8]) -> bool {
        let Some(length) = handshake.len().checked_sub(MACS) else {
            return false;
        };
        let (message, macs) = handshake.split_at(length);
        let mut mac = Blake2sMac::<U16>::new(&self.0);
        mac.update(message);
        mac.finalize_fixed()[..] == macs[..16]
    }
}
