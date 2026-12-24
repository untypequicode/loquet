//! Le secret d'une invitation, et ce que deux PC se disent sous ce secret.
//!
//! Le relais n'en voit qu'un numéro, tiré du secret sans permettre de le retrouver. La clé
//! de chaque PC est liée au message : le relais ne peut pas la remplacer par une autre.

use std::{fmt, net::Ipv4Addr};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    KeyInit as _, XChaCha20Poly1305, XNonce,
    aead::{Aead as _, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;

use crate::{InvalidKey, Key};

const SALT: &[u8] = b"loquet relay invitation 1";
const NONCE: usize = 24;

/// Bien plus que [`Joining`] et [`Acceptance`].
const MAX_SEALED: usize = 300;

/// Ne s'affiche jamais, même dans un message de débogage.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Secret([u8; 16]);

/// Le numéro d'une invitation, tel que le relais le connaît.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ticket([u8; 32]);

/// Un message chiffré et signé, que seul celui qui a le secret peut lire ou écrire.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sealed(Vec<u8>);

/// Les clés auxquelles un message est lié. Avec une autre, il est illisible.
#[derive(Clone, Copy)]
pub struct Context {
    pub relay: Key,
    pub inviter: Key,
    pub guest: Key,
}

/// Ce qu'envoie la personne invitée.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Joining {
    pub address: Ipv4Addr,
    /// Le nom de son PC, à vérifier avant de s'en servir.
    pub name: String,
}

/// Ce que répond l'invitant, une fois qu'il a tout vérifié.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Acceptance {
    pub address: Ipv4Addr,
}

/// Chaque message a son usage : l'un ne peut pas passer pour l'autre.
trait Message: Serialize + DeserializeOwned {
    const USE: &'static [u8];
}

impl Message for Joining {
    const USE: &'static [u8] = b"joining";
}

impl Message for Acceptance {
    const USE: &'static [u8] = b"acceptance";
}

impl Secret {
    pub fn random() -> Result<Self, getrandom::Error> {
        let mut secret = [0; 16];
        getrandom::getrandom(&mut secret)?;
        Ok(Self(secret))
    }

    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// À n'écrire que dans le code de l'invitation.
    pub(crate) fn bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn ticket(&self) -> Ticket {
        Ticket(self.derive(b"ticket"))
    }

    fn derive(&self, usage: &[u8]) -> [u8; 32] {
        let mut key = [0; 32];
        Hkdf::<Sha256>::new(Some(SALT), &self.0)
            .expand(usage, &mut key)
            .expect("32 bytes is a valid length");
        key
    }

    pub fn seal_joining(&self, message: &Joining, context: &Context) -> Option<Sealed> {
        self.seal(message, context)
    }

    pub fn open_joining(&self, sealed: &Sealed, context: &Context) -> Option<Joining> {
        self.open(sealed, context)
    }

    pub fn seal_acceptance(&self, message: &Acceptance, context: &Context) -> Option<Sealed> {
        self.seal(message, context)
    }

    pub fn open_acceptance(&self, sealed: &Sealed, context: &Context) -> Option<Acceptance> {
        self.open(sealed, context)
    }

    fn seal<T: Message>(&self, message: &T, context: &Context) -> Option<Sealed> {
        let mut nonce = [0; NONCE];
        getrandom::getrandom(&mut nonce).ok()?;
        let payload = Payload {
            msg: &serde_json::to_vec(message).ok()?,
            aad: &context.bytes(),
        };
        let cipher = XChaCha20Poly1305::new(&self.derive(T::USE).into());
        let sealed = cipher.encrypt(XNonce::from_slice(&nonce), payload).ok()?;
        let sealed = [&nonce[..], &sealed].concat();
        (sealed.len() <= MAX_SEALED).then_some(Sealed(sealed))
    }

    fn open<T: Message>(&self, sealed: &Sealed, context: &Context) -> Option<T> {
        let (nonce, sealed) = sealed.0.split_at_checked(NONCE)?;
        let payload = Payload {
            msg: sealed,
            aad: &context.bytes(),
        };
        let cipher = XChaCha20Poly1305::new(&self.derive(T::USE).into());
        let message = cipher.decrypt(XNonce::from_slice(nonce), payload).ok()?;
        serde_json::from_slice(&message).ok()
    }
}

impl Context {
    fn bytes(&self) -> Vec<u8> {
        [self.relay.0, self.inviter.0, self.guest.0].concat()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("Secret")
    }
}

impl TryFrom<String> for Secret {
    type Error = InvalidKey;

    fn try_from(text: String) -> Result<Self, InvalidKey> {
        decode(text).map(Self)
    }
}

impl From<Secret> for String {
    fn from(secret: Secret) -> Self {
        STANDARD.encode(secret.0)
    }
}

impl TryFrom<String> for Ticket {
    type Error = InvalidKey;

    fn try_from(text: String) -> Result<Self, InvalidKey> {
        decode(text).map(Self)
    }
}

impl From<Ticket> for String {
    fn from(ticket: Ticket) -> Self {
        STANDARD.encode(ticket.0)
    }
}

impl TryFrom<String> for Sealed {
    type Error = InvalidKey;

    fn try_from(text: String) -> Result<Self, InvalidKey> {
        if text.len() > MAX_SEALED.div_ceil(3) * 4 {
            return Err(InvalidKey);
        }
        STANDARD.decode(text).map(Self).map_err(|_| InvalidKey)
    }
}

impl From<Sealed> for String {
    fn from(sealed: Sealed) -> Self {
        STANDARD.encode(sealed.0)
    }
}

fn decode<const N: usize>(text: String) -> Result<[u8; N], InvalidKey> {
    let bytes = STANDARD.decode(text).map_err(|_| InvalidKey)?;
    bytes.try_into().map_err(|_| InvalidKey)
}
