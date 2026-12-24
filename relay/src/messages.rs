//! Tous les textes affichés, en français et en anglais.

use std::env;

use crate::admin::{Overview, Refusal};

pub struct Messages {
    pub usage: &'static str,
    pub invalid_key: &'static str,
    pub not_running: &'static str,
    key: &'static str,
    port: &'static str,
    no_peers: &'static str,
    /// `{address}` et `{seconds}`.
    online: &'static str,
    offline: &'static str,
    with: &'static str,
    same_key: &'static str,
    own_key: &'static str,
    unknown_key: &'static str,
    unknown_pair: &'static str,
    full: &'static str,
    save_failed: &'static str,
}

const FRENCH: Messages = Messages {
    usage: "\
Utilisation :
  loquet-relay                       Lance le relais
  loquet-relay show                  Affiche sa clé publique, les PC et qui voit qui
  loquet-relay allow <clé> <clé>     Permet à deux PC de se joindre
  loquet-relay remove <clé>          Oublie un PC
  loquet-relay remove <clé> <clé>    Sépare deux PC
  loquet-relay health                Rend 0 si le relais tourne

<clé> : une clé publique WireGuard.
Variables : LOQUET_RELAY_PORT (51877 par défaut), LOQUET_RELAY_DATA (/data par défaut).",
    invalid_key: "Ce n'est pas une clé publique WireGuard.",
    not_running: "Le relais ne répond pas",
    key: "Clé publique du relais",
    port: "Port UDP",
    no_peers: "Aucun PC.",
    online: "en ligne, {address}, vu il y a {seconds} s",
    offline: "hors ligne",
    with: "voit",
    same_key: "Il faut deux clés différentes.",
    own_key: "C'est la clé du relais lui-même.",
    unknown_key: "Le relais ne connaît pas cette clé.",
    unknown_pair: "Ces deux clés ne se voyaient pas.",
    full: "Le relais a atteint son nombre maximum de PC ou de paires.",
    save_failed: "Impossible d'enregistrer le changement",
};

const ENGLISH: Messages = Messages {
    usage: "\
Usage:
  loquet-relay                     Run the relay
  loquet-relay show                Show its public key, the PCs and who sees whom
  loquet-relay allow <key> <key>   Let two PCs reach each other
  loquet-relay remove <key>        Forget a PC
  loquet-relay remove <key> <key>  Separate two PCs
  loquet-relay health              Return 0 if the relay is running

<key>: a WireGuard public key.
Variables: LOQUET_RELAY_PORT (51877 by default), LOQUET_RELAY_DATA (/data by default).",
    invalid_key: "This is not a WireGuard public key.",
    not_running: "The relay is not responding",
    key: "Public key of the relay",
    port: "UDP port",
    no_peers: "No PCs.",
    online: "online, {address}, heard {seconds} s ago",
    offline: "offline",
    with: "sees",
    same_key: "Two different keys are needed.",
    own_key: "This is the key of the relay itself.",
    unknown_key: "The relay does not know this key.",
    unknown_pair: "These two keys did not see each other.",
    full: "The relay has reached its maximum number of PCs or pairs.",
    save_failed: "Could not save the change",
};

impl Messages {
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

    pub fn overview(&self, overview: &Overview) -> String {
        let mut lines = vec![
            format!("{}: {}", self.key, overview.key),
            format!("{}: {}", self.port, overview.port),
        ];
        if overview.peers.is_empty() {
            lines.push(self.no_peers.to_owned());
        }
        for peer in &overview.peers {
            let state = match peer.online {
                Some((address, seconds)) => self
                    .online
                    .replace("{address}", &address.to_string())
                    .replace("{seconds}", &seconds.to_string()),
                None => self.offline.to_owned(),
            };
            lines.push(format!("{} ({state})", peer.key));
            let friends = peer.friends.iter();
            lines.extend(friends.map(|friend| format!("  {} {friend}", self.with)));
        }
        lines.join("\n")
    }

    pub fn refusal(&self, refusal: &Refusal) -> String {
        match refusal {
            Refusal::SameKey => self.same_key.to_owned(),
            Refusal::OwnKey => self.own_key.to_owned(),
            Refusal::UnknownKey => self.unknown_key.to_owned(),
            Refusal::UnknownPair => self.unknown_pair.to_owned(),
            Refusal::Full => self.full.to_owned(),
            Refusal::SaveFailed(error) => format!("{} ({error})", self.save_failed),
        }
    }
}
