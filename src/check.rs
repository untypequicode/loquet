//! La question et la réponse du test d'accès, telles que `loquet check --json` les
//! affiche.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::protocol::{ConflictKind, LinkKind, Protocol};

/// Ce membre peut-il joindre ce port de ce PC ?
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Question {
    pub member: String,
    pub protocol: Protocol,
    pub port: u16,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Check {
    #[serde(flatten)]
    pub question: Question,
    /// Celui de l'adresse la plus près d'aboutir : une seule qui passe suffit.
    #[serde(flatten)]
    pub verdict: Verdict,
    pub addresses: Vec<AddressCheck>,
}

/// La réponse pour une seule adresse d'un appareil.
#[derive(Debug, Serialize, Deserialize)]
pub struct AddressCheck {
    pub device: String,
    pub address: IpAddr,
    #[serde(default)]
    pub via: LinkKind,
    #[serde(flatten)]
    pub verdict: Verdict,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum Verdict {
    Yes,
    No(Blocked),
    Unknown(Doubt),
}

/// Ce qui bloque en premier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Blocked {
    Lockdown,
    /// Dans ce groupe, le membre n'a aucune adresse que le lien peut joindre.
    NoAddress {
        group: String,
    },
    /// Le groupe n'a pas de lien choisi.
    NoLink {
        group: String,
    },
    LinkStopped {
        link: String,
    },
    /// Le lien passe par un relais, qui ne sait pas à quelle clé mène cette adresse.
    NoKey {
        link: String,
    },
    /// Tailscale ne montre plus cet appareil, ou ne répond pas.
    NotShared {
        device: String,
    },
    /// Rien d'ouvert dans ce groupe ne donne l'accès.
    GroupOff {
        group: String,
    },
    OpeningExpired {
        group: String,
    },
    NotPermitted,
    AddressDisabled {
        conflict: ConflictKind,
    },
    NotListening,
    /// L'accès est autorisé, mais le service n'écoute pas sur l'adresse du lien.
    ListensElsewhere {
        listening_on: Vec<IpAddr>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Doubt {
    /// L'accès est autorisé, mais ce PC envoie ce port ailleurs, comme le fait Docker.
    Redirected,
}
