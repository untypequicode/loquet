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
            let request =
                format!("iifname \"{name}\" meta oifkind \"bridge\" {family} saddr {devices}");
            let reply =
                format!("meta iifkind \"bridge\" oifname \"{name}\" {family} daddr {devices}");
            for port in published(&grant.incoming) {
                let origin = format!("ct status dnat ct original {family} daddr {own}{port}");
                for (packet, direction) in [(&request, "original"), (&reply, "reply")] {
                    let matches = format!("{packet} {origin}{deadline}");
                    text += &format!("{matches} ct direction {direction} accept\n");
                    // Une erreur porte le sens de l'échange dont elle parle.
                    text += &format!("{matches} jump icmp_errors\n");
                }
            }
        }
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
