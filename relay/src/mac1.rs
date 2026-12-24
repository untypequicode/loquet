//! Reconnaître à qui s'adresse une poignée de main, sans la déchiffrer.

use blake2::{
    Blake2s256, Blake2sMac,
    digest::{Digest as _, FixedOutput as _, KeyInit as _, Update as _, consts::U16},
};
use loquet_control::Key;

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
