//! Tous les textes affichés, en français et en anglais. Un champ oublié dans une
//! langue empêche la compilation.

use std::env;

pub struct Messages {
    pub usage: &'static str,
    pub no_groups: &'static str,
    pub permanent: &'static str,
    pub members: &'static str,
    pub incoming: &'static str,
    pub outgoing: &'static str,
    pub everything: &'static str,
    pub nothing: &'static str,
    pub unknown_command: &'static str,
    pub unexpected_argument: &'static str,
    pub not_allowed: &'static str,
    pub service_unavailable: &'static str,
    pub version_mismatch: &'static str,
}

const FRENCH: Messages = Messages {
    usage: "\
Utilisation :
  loquet status [--json]   Affiche les groupes et leur état",
    no_groups: "Aucun groupe.",
    permanent: "permanent",
    members: "Membres",
    incoming: "Entrant",
    outgoing: "Sortant",
    everything: "tout",
    nothing: "rien",
    unknown_command: "Commande inconnue : ",
    unexpected_argument: "Argument inattendu : ",
    not_allowed: "Ce compte n'a pas le droit d'utiliser Loquet. \
Ajoute-le à services.loquet.users dans la config NixOS, puis reconnecte-toi.",
    service_unavailable: "Loquet ne répond pas. Vérifie que services.loquet.enable est actif, \
puis regarde « systemctl status loquetd.socket loquetd.service »",
    version_mismatch: "loquet et loquetd ne se comprennent pas. \
Si Loquet vient d'être mis à jour, réessaie dans une minute.",
};

const ENGLISH: Messages = Messages {
    usage: "\
Usage:
  loquet status [--json]   Show the groups and their state",
    no_groups: "No groups.",
    permanent: "permanent",
    members: "Members",
    incoming: "Incoming",
    outgoing: "Outgoing",
    everything: "everything",
    nothing: "nothing",
    unknown_command: "Unknown command: ",
    unexpected_argument: "Unexpected argument: ",
    not_allowed: "This account is not allowed to use Loquet. \
Add it to services.loquet.users in the NixOS config, then log in again.",
    service_unavailable: "Loquet is not responding. Check that services.loquet.enable is on, \
then look at \"systemctl status loquetd.socket loquetd.service\"",
    version_mismatch: "loquet and loquetd do not understand each other. \
If Loquet was just updated, try again in a minute.",
};

impl Messages {
    /// Les textes dans la langue du système.
    pub fn from_env() -> &'static Self {
        // Ordre POSIX : la première variable non vide décide.
        let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
            .into_iter()
            .filter_map(|name| env::var(name).ok())
            .find(|value| !value.is_empty())
            .unwrap_or_default();
        match locale.split(['_', '.', '@']).next() {
            Some("fr") => &FRENCH,
            _ => &ENGLISH,
        }
    }
}
