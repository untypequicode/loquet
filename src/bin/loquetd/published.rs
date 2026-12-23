//! Les ports publiés par Docker : les mêmes autorisations que les autres ports,
//! vérifiées là où ce PC transmet les paquets.

use loquet::protocol::{Access, Ports};

use crate::{
    Config,
    access::Grant,
    filter::{addresses, deadline, set},
};

/// Docker a déjà remplacé l'adresse et le port de ce PC par ceux du conteneur. On
/// compare donc la demande d'origine, telle que le membre l'a envoyée.
///
/// Un conteneur est toujours derrière un pont : une redirection vers une autre
/// machine du réseau local reste bloquée. Il ne peut que répondre, car le sortant
/// permis est celui de ce PC.
pub fn rules(config: &Config, grants: &[Grant]) -> String {
    let mut text = String::new();
    for grant in grants {
        let Some(link) = config.links.get(&grant.link) else {
            continue;
        };
        let name = &grant.link;
        let deadline = grant.until.map(deadline).unwrap_or_default();
        for family in ["ip", "ip6"] {
            let (Some(own), Some(devices)) = (
                addresses(&link.addresses, family),
                addresses(&grant.devices, family),
            ) else {
                continue;
            };
            let request = format!("iifname \"{name}\" {family} saddr {devices}");
            let reply = format!("oifname \"{name}\" {family} daddr {devices}");
            let own = format!("{family} daddr {own}");
            for port in published(&grant.incoming) {
                let origin = format!("{own}{port}{deadline}");
                text += &exchange(&request, &reply, &origin, "accept");
            }
        }
    }
    text
}

/// `origin` : ce que visait la demande, avant que Docker la redirige.
pub fn exchange(request: &str, reply: &str, origin: &str, verdict: &str) -> String {
    let mut text = String::new();
    for (packet, direction) in [
        (format!("meta oifkind \"bridge\" {request}"), "original"),
        (format!("meta iifkind \"bridge\" {reply}"), "reply"),
    ] {
        let matches = format!("{packet} ct status dnat ct original {origin}");
        text += &format!("{matches} ct direction {direction} {verdict}\n");
        // Une erreur porte le sens de l'échange dont elle parle.
        text += &format!("{matches} jump icmp_errors\n");
    }
    text
}

fn published(access: &Access) -> Vec<String> {
    match access {
        Access::All => vec![String::new()],
        Access::Only(Ports { tcp, udp, .. }) => [("tcp", tcp), ("udp", udp)]
            .into_iter()
            .filter(|(_, ranges)| !ranges.is_empty())
            .map(|(protocol, ranges)| {
                let ranges = set(ranges);
                format!(" ct original protocol {protocol} ct original proto-dst {ranges}")
            })
            .collect(),
    }
}
