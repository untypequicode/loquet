//! Ce qu'il faut pour rendre permanent un groupe limité. C'est `loquet` qui l'écrit en
//! code Nix. Rien ici ne vient des clés.

use loquet::protocol::{Access, Export, Group, Ports, Refusal, Scope};

use crate::{
    Config,
    access::incoming_ports,
    openings::{find, is_declared_twice},
    services::Catalog,
};

/// `catalog` : avec les services du propriétaire.
pub fn export(
    groups: &[Group],
    name: &str,
    config: &Config,
    catalog: &Catalog,
) -> Result<Export, Refusal> {
    let group = find(groups, name).ok_or_else(|| Refusal::UnknownGroup(name.to_owned()))?;
    if group.permanent {
        return Err(Refusal::PermanentGroup(name.to_owned()));
    }
    let link = group.link.clone();
    let link = link.ok_or_else(|| Refusal::NoLink(name.to_owned()))?;
    let declared_twice = is_declared_twice(groups, group);
    let mut group = group.clone();
    group.sensitive = catalog.sensitive_names(&incoming_ports(&group, &Scope::default()));

    // Le module refuse une adresse que le lien ne peut pas joindre, et un appareil
    // sans adresse.
    let mut unreachable = Vec::new();
    if let Some(declared) = config.links.get(&link) {
        for member in &mut group.members {
            for device in &mut member.devices {
                device.addresses.retain(|address| {
                    let mut own = declared.addresses.iter();
                    let reachable = own.any(|own| own.is_ipv6() == address.is_ipv6());
                    if !reachable {
                        unreachable.push(*address);
                    }
                    reachable
                });
            }
            member.devices.retain(|device| !device.addresses.is_empty());
        }
    }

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
        link_declared: config.links.contains_key(&link),
        link,
        services,
        declared_twice,
        unreachable,
        lost_services,
        group,
    })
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
