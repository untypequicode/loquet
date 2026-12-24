//! Ce qu'il faut pour rendre permanent un groupe limité. C'est `loquet` qui l'écrit en
//! code Nix. Rien ici ne vient des clés.

use std::collections::BTreeMap;

use loquet::{
    protocol::{Access, Export, Group, ImportedLink, Ports, Refusal, Scope},
    wireguard::{Key, LINK_PREFIX},
};

use crate::{
    Config,
    access::incoming_ports,
    openings::{find, is_declared_twice},
    store::Store,
};

/// `config` : sans les liens importés.
pub fn export(
    groups: &[Group],
    name: &str,
    config: &Config,
    store: &Store,
) -> Result<Export, Refusal> {
    let group = find(groups, name).ok_or_else(|| Refusal::UnknownGroup(name.to_owned()))?;
    if group.permanent {
        return Err(Refusal::PermanentGroup(name.to_owned()));
    }
    let link = group.link.as_deref();
    let link = link.ok_or_else(|| Refusal::NoLink(name.to_owned()))?;
    if config.tailscale.as_deref() == Some(link) {
        return Err(Refusal::OnlyTailscale(name.to_owned()));
    }
    let links = config.clone().with_imported(store).links;
    if store
        .links()
        .get(link)
        .is_some_and(|link| link.relay().is_some())
    {
        return Err(Refusal::OnlyRelay(name.to_owned()));
    }
    let known = links.get(link);
    let known = known.ok_or_else(|| Refusal::UnknownLink(link.to_owned()))?;
    let (link, imported) = name_in_nixos(link, config, store);
    let catalog = store.catalog(&config.services);
    let declared_twice = is_declared_twice(groups, group);
    let mut group = group.clone();
    group.sensitive = catalog.sensitive_names(&incoming_ports(&group, &Scope::default()));

    // Le module refuse une adresse que le lien ne peut pas joindre, et un appareil
    // sans adresse.
    // Par un relais, il refuse aussi un appareil sans clé.
    let (mut public_keys, mut without_key) = (BTreeMap::new(), Vec::new());
    let (mut unreachable, mut without_tailscale) = (Vec::new(), Vec::new());
    for member in &mut group.members {
        for device in &mut member.devices {
            device.addresses.retain(|address| {
                let mut own = known.addresses.iter();
                let reachable = own.any(|own| own.is_ipv6() == address.is_ipv6());
                if reachable && known.peers.is_some() {
                    let key = known.key_for(address);
                    let Some(key) = key.and_then(|key| Key::try_from(key.to_owned()).ok()) else {
                        without_key.push(*address);
                        return false;
                    };
                    public_keys.insert(*address, key);
                }
                if !reachable {
                    unreachable.push(*address);
                }
                reachable
            });
            if device.tailscale.take().is_some() {
                without_tailscale.push(format!("{}, {}", member.name, device.name));
            }
        }
        member.devices.retain(|device| !device.addresses.is_empty());
    }

    // Avec un seul appareil, le module n'a pas besoin de choix.
    let several = group.members.iter().filter(|m| m.devices.len() > 1);
    let primaries = several
        .filter_map(|member| {
            let primary = store.primary(&member.name)?;
            let mut devices = member.devices.iter();
            devices
                .any(|device| device.name == *primary)
                .then(|| (member.name.clone(), primary.clone()))
        })
        .collect();

    let (mut services, mut lost_services) = (Vec::new(), Vec::new());
    for ports in all_ports(&mut group) {
        ports.services.retain(|service| {
            let Some(known) = catalog.get(&service.name) else {
                lost_services.push(service.name.clone());
                return false;
            };
            if config.services.get(&service.name).is_none() && !services.contains(known) {
                services.push(known.clone());
            }
            true
        });
    }
    lost_services.sort();
    lost_services.dedup();
    services.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(Export {
        link,
        imported,
        public_keys,
        without_key,
        services,
        primaries,
        declared_twice,
        unreachable,
        lost_services,
        without_tailscale,
        group,
    })
}

/// Le nom du lien dans NixOS, et le lien importé s'il reste à le déclarer.
fn name_in_nixos(link: &str, config: &Config, store: &Store) -> (String, Option<ImportedLink>) {
    let Some(imported) = store.links().get(link) else {
        return (link.to_owned(), None);
    };
    let imported = imported.export(link);
    // Un premier groupe exporté a déjà pu apporter ce lien dans NixOS.
    let known = config.links.iter().find(|(_, link)| {
        let mut own = imported.addresses.iter();
        link.public_key == imported.server_key.to_string()
            && own.all(|address| link.addresses.contains(address))
    });
    if let Some((name, _)) = known {
        return (name.clone(), None);
    }
    // NixOS refuse le préfixe des liens importés. Celui-ci a la même longueur : le nom
    // reste assez court pour une interface.
    let suffix = link.strip_prefix(LINK_PREFIX).unwrap_or(link);
    (format!("wg-{suffix}"), Some(imported))
}

fn all_ports(group: &mut Group) -> impl Iterator<Item = &mut Ports> {
    let shared = [&mut group.incoming, &mut group.outgoing];
    let shared = shared.into_iter().filter_map(|access| match access {
        Access::Only(ports) => Some(ports),
        Access::All => None,
    });
    let members = group.members.iter_mut();
    shared.chain(members.flat_map(|member| [&mut member.incoming, &mut member.outgoing]))
}
