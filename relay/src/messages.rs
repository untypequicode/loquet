//! Tous les textes affichés, en français et en anglais.

use std::{env, net::Ipv4Addr};

use crate::admin::{Overview, Refusal};

pub struct Messages {
    pub usage: &'static str,
    pub invalid_key: &'static str,
    pub not_running: &'static str,
    pub bad_duration: &'static str,
    pub no_endpoint: &'static str,
    pub invited: &'static str,
    key: &'static str,
    port: &'static str,
    network: &'static str,
    invitations: &'static str,
    no_peers: &'static str,
    admin: &'static str,
    /// `{address}` et `{seconds}`.
    online: &'static str,
    offline: &'static str,
    with: &'static str,
    same_key: &'static str,
    own_key: &'static str,
    unknown_key: &'static str,
    unknown_pair: &'static str,
    bad_endpoint: &'static str,
    full: &'static str,
    save_failed: &'static str,
}

const FRENCH: Messages = Messages {
    usage: "\
Utilisation :
  loquet-relay                       Lance le relais
  loquet-relay show                  Affiche sa clé publique, les PC et qui voit qui
  loquet-relay invite [--for <durée>] [<serveur>[:<port>]]
                                     Donne un code pour un premier PC, à taper dessus :
                                     loquet relay join
                                     Ce PC peut ensuite en inviter d'autres.
  loquet-relay allow <clé> <clé>     Permet à deux PC de se joindre, sans invitation
  loquet-relay remove <clé>          Oublie un PC
  loquet-relay remove <clé> <clé>    Sépare deux PC
  loquet-relay health                Rend 0 si le relais tourne

<clé> : une clé publique WireGuard.
<durée> : 30min, 24h ou 7j. 24 h par défaut.
<serveur> : le nom ou l'adresse que les PC utilisent pour joindre ce serveur.
Variables :
  LOQUET_RELAY_ENDPOINT   <serveur>[:<port>] des invitations
  LOQUET_RELAY_NETWORK    Le réseau /16 des PC, comme 10.91.0.0/16. Au hasard par défaut
  LOQUET_RELAY_PORT       51877 par défaut
  LOQUET_RELAY_DATA       /data par défaut",
    invalid_key: "Ce n'est pas une clé publique WireGuard.",
    not_running: "Le relais ne répond pas",
    bad_duration: "Durée invalide : il faut par exemple 30min, 24h ou 7j, une semaine au plus.",
    no_endpoint: "Où les PC peuvent-ils joindre ce serveur ? Ajoute son nom ou son adresse à la \
commande, comme « invite relais.example.org », ou donne LOQUET_RELAY_ENDPOINT.",
    invited: "Ce code ne sert qu'une fois, et ne sera plus affiché. Sur le PC : loquet relay join, puis ce code",
    key: "Clé publique du relais",
    port: "Port UDP",
    network: "Réseau des PC",
    invitations: "Invitations en attente",
    no_peers: "Aucun PC.",
    admin: "peut inviter",
    online: "en ligne, {address}, vu il y a {seconds} s",
    offline: "hors ligne",
    with: "voit",
    same_key: "Il faut deux clés différentes.",
    own_key: "C'est la clé du relais lui-même.",
    unknown_key: "Le relais ne connaît pas cette clé.",
    unknown_pair: "Ces deux clés ne se voyaient pas.",
    bad_endpoint: "Ce n'est pas l'adresse d'un serveur.",
    full: "Le relais a atteint son nombre maximum de PC, de paires ou d'invitations.",
    save_failed: "Impossible d'enregistrer le changement",
};

const ENGLISH: Messages = Messages {
    usage: "\
Usage:
  loquet-relay                     Run the relay
  loquet-relay show                Show its public key, the PCs and who sees whom
  loquet-relay invite [--for <duration>] [<server>[:<port>]]
                                   Give a code for a first PC, to type on it:
                                   loquet relay join
                                   This PC can then invite others.
  loquet-relay allow <key> <key>   Let two PCs reach each other, with no invitation
  loquet-relay remove <key>        Forget a PC
  loquet-relay remove <key> <key>  Separate two PCs
  loquet-relay health              Return 0 if the relay is running

<key>: a WireGuard public key.
<duration>: 30min, 24h or 7d. 24 h by default.
<server>: the name or address that PCs use to reach this server.
Variables:
  LOQUET_RELAY_ENDPOINT   <server>[:<port>] of the invitations
  LOQUET_RELAY_NETWORK    The /16 network of the PCs, such as 10.91.0.0/16. Random by default
  LOQUET_RELAY_PORT       51877 by default
  LOQUET_RELAY_DATA       /data by default",
    invalid_key: "This is not a WireGuard public key.",
    not_running: "The relay is not responding",
    bad_duration: "Invalid duration: use for example 30min, 24h or 7d, one week at most.",
    no_endpoint: "Where can PCs reach this server? Add its name or address to the command, \
as in \"invite relay.example.org\", or set LOQUET_RELAY_ENDPOINT.",
    invited: "This code works only once, and will not be shown again. On the PC: loquet relay join, then this code",
    key: "Public key of the relay",
    port: "UDP port",
    network: "Network of the PCs",
    invitations: "Pending invitations",
    no_peers: "No PCs.",
    admin: "can invite",
    online: "online, {address}, heard {seconds} s ago",
    offline: "offline",
    with: "sees",
    same_key: "Two different keys are needed.",
    own_key: "This is the key of the relay itself.",
    unknown_key: "The relay does not know this key.",
    unknown_pair: "These two keys did not see each other.",
    bad_endpoint: "This is not the address of a server.",
    full: "The relay has reached its maximum number of PCs, pairs or invitations.",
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
        let [a, b, ..] = overview.control.octets();
        let network = Ipv4Addr::new(a, b, 0, 0);
        let mut lines = vec![
            format!("{}: {}", self.key, overview.key),
            format!("{}: {}", self.port, overview.port),
            format!("{}: {}/16", self.network, network),
        ];
        if overview.invitations > 0 {
            lines.push(format!("{}: {}", self.invitations, overview.invitations));
        }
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
            let mut line = format!("{} ({state})", peer.key);
            if let Some(address) = peer.registered.address {
                line += &format!(", {address}");
            }
            if peer.registered.admin {
                line += &format!(", {}", self.admin);
            }
            lines.push(line);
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
            Refusal::BadEndpoint => self.bad_endpoint.to_owned(),
            Refusal::Full => self.full.to_owned(),
            Refusal::SaveFailed(error) => format!("{} ({error})", self.save_failed),
        }
    }
}
