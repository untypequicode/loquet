//! Ce que se disent un PC et le relais, dans leur session WireGuard, et ce que deux PC se
//! disent à travers lui sans qu'il puisse le lire ni le changer. Voir l'ADR 9.
//!
//! Tout vient du réseau : chaque valeur est vérifiée dès sa lecture.

mod invitation;
mod key;
mod seal;

#[cfg(test)]
mod tests;

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

pub use invitation::{InvalidCode, Invitation, Inviter, MAX_CODE, is_endpoint, is_neighbor};
pub use key::{InvalidKey, Key};
pub use seal::{Acceptance, Context, Joining, Sealed, Secret, Ticket};

/// Le port UDP du relais, dans la session.
pub const PORT: u16 = 51877;

/// Un message tient dans un paquet, même sur le lien le plus étroit.
pub const MAX_MESSAGE: usize = 1200;

/// La plus longue vie d'une invitation : une semaine.
pub const MAX_LIFETIME: u32 = 7 * 24 * 60 * 60;
pub const DEFAULT_LIFETIME: u32 = 24 * 60 * 60;

/// Le temps que garde le relais une réponse pour un PC éteint.
pub const REPLY_LIFETIME: u32 = 7 * 24 * 60 * 60;

/// Une demande d'un PC, que sa clé désigne. La refaire ne change rien : un message peut se
/// perdre, ou arriver deux fois.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Request {
    /// Le relais connaît-il ce PC ?
    Hello,
    /// Réserve une invitation, que le relais ne connaît que par ce numéro.
    Invite {
        ticket: Ticket,
        seconds: u32,
    },
    Cancel {
        ticket: Ticket,
    },
    /// La prochaine personne qui répond à une invitation de ce PC.
    Next,
    /// L'invitant a vérifié cette clé : le relais laisse les deux PC se joindre.
    Accept {
        ticket: Ticket,
        key: Key,
        reply: Sealed,
    },
    /// L'invitation ne vaut plus rien.
    Reject {
        ticket: Ticket,
    },
    /// Répond à une invitation. Sans `request`, elle vient du relais lui-même.
    Join {
        ticket: Ticket,
        request: Option<Sealed>,
    },
    /// L'invitant a fait lui-même cette clé, pour un appareil sans Loquet, comme un téléphone :
    /// personne ne répondra à l'invitation. Un relais plus ancien ne répond rien.
    Register {
        ticket: Ticket,
        key: Key,
    },
    /// Ces deux PC ne se voient plus.
    Separate {
        key: Key,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Answer {
    Hello(Option<Registered>),
    /// L'adresse réservée à la personne invitée. Absente si l'invitant n'administre pas le
    /// relais : il ne peut inviter que quelqu'un qui y est déjà.
    Invited {
        address: Option<Ipv4Addr>,
    },
    Done,
    Next(Option<Arrival>),
    /// L'invitant n'a pas encore répondu.
    Waiting,
    Joined {
        registered: Registered,
        /// Absente si l'invitation vient du relais lui-même.
        reply: Option<Sealed>,
    },
    Refused(Refusal),
}

/// Ce que le relais sait d'un PC.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Registered {
    /// Celle qu'il lui a donnée. Absente si sa clé a été permise à la main.
    pub address: Option<Ipv4Addr>,
    /// Il peut inviter des PC que le relais ne connaît pas encore.
    pub admin: bool,
}

/// Quelqu'un répond à une invitation. Seul ce que contient `request` est sûr.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Arrival {
    pub ticket: Ticket,
    pub key: Key,
    /// L'adresse que le relais lui avait déjà donnée. Absente s'il ne le connaît pas : il doit
    /// alors prendre celle de l'invitation.
    pub registered: Option<Ipv4Addr>,
    pub request: Sealed,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Refusal {
    /// Elle n'existe pas ou plus : expirée, annulée, refusée, ou utilisée par un autre.
    UnknownInvitation,
    /// Le relais ne connaît pas ce PC, et l'invitant n'administre pas le relais.
    NotAllowed,
    /// Le relais ne connaît pas ce PC.
    NotRegistered,
    Full,
}

/// Un message, avec le numéro qui relie la réponse à sa demande.
#[derive(Debug, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub id: u32,
    pub body: T,
}
