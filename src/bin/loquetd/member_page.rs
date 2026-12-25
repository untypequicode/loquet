//! La page des membres : ce qu'un membre joint sur ce PC en ce moment, et rien sur les autres.
//! Voir l'ADR 14.

use std::{fs, net::IpAddr};

use loquet::protocol::{
    Access, Direction, Group, Member, MemberAccess, MemberView, Ports, Protocol, Refusal, Response,
    Scope, Target,
};

use crate::{Service, network::Network, openings::now};

/// Le compte de son serveur, dans `nix/member-page.nix`.
pub const ACCOUNT: &str = "loquet-member-page";

impl Service {
    /// `from` : l'adresse de l'appareil qui demande. `own` : celle de ce PC qu'il a jointe.
    pub fn member_page(&self, from: &IpAddr, own: &IpAddr) -> Response {
        // N'importe qui peut provoquer cette demande : lire le réseau, qui prend du temps, ne se
        // fait que pour un membre, et sans retenir les autres demandes.
        let state = self.state().clone();
        if state.locked || *self.is_cut() {
            return Response::Refused(Refusal::Lockdown);
        }
        let mut groups = self.groups(&state.store);
        let mut members = groups.iter().flat_map(|group| &group.members);
        if !members.any(|member| has(member, from)) {
            return Response::Refused(Refusal::NotOpen);
        }
        Network::read(&self.config, &state.store).keep_usable(&mut groups);
        let now = now();
        let mut open = Vec::new();
        for group in &groups {
            let mut members = group.members.iter();
            let Some(member) = members.find(|member| has(member, from)) else {
                continue;
            };
            if !state.openings.is_restricted_now(group) {
                add(&mut open, group, member, &Scope::default(), None);
            }
            for opening in state.openings.describe(group, now) {
                let only = opening.scope.member.as_ref();
                if only.is_none_or(|name| *name == member.name) {
                    add(
                        &mut open,
                        group,
                        member,
                        &opening.scope,
                        opening.seconds_left,
                    );
                }
            }
        }
        let config = self.config(&state.store);
        let mut shares = state.openings.shares.describe(&config, &groups, now, false);
        shares.retain(|share| {
            let mut readers = share.readers.iter();
            let is_theirs = readers.any(|reader| reader.addresses.contains(from));
            // Mes PC joignent déjà tout : cette page n'est pas pour eux.
            is_theirs && !share.with.is_own() && share.addresses.contains(own)
        });
        if open.is_empty() && shares.is_empty() {
            return Response::Refused(Refusal::NotOpen);
        }
        // Le plus court d'abord : c'est lui qu'il ne faut pas manquer.
        open.sort_by_key(|access| access.seconds_left.unwrap_or(u64::MAX));
        let name = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        Response::MemberPage(MemberView {
            pc: name.trim().split('.').next().unwrap_or_default().to_owned(),
            open,
            shares,
        })
    }
}

fn has(member: &Member, address: &IpAddr) -> bool {
    member.devices.iter().any(|device| {
        let tailscale = device.tailscale.iter().flat_map(|device| &device.addresses);
        device
            .addresses
            .iter()
            .chain(tailscale)
            .any(|known| known == address)
    })
}

/// Ce que cette partie du groupe laisse ce membre joindre ici.
fn add(
    open: &mut Vec<MemberAccess>,
    group: &Group,
    member: &Member,
    scope: &Scope,
    seconds_left: Option<u64>,
) {
    let shared = match &group.incoming {
        Access::Only(ports) => ports.clone(),
        Access::All => Ports::default(),
    };
    let mut found = Vec::new();
    match &scope.permission {
        None => {
            for ports in [&shared, &member.incoming] {
                found.extend(
                    ports
                        .tcp
                        .iter()
                        .map(|range| (Protocol::Tcp, range.clone(), None)),
                );
                found.extend(
                    ports
                        .udp
                        .iter()
                        .map(|range| (Protocol::Udp, range.clone(), None)),
                );
                for service in &ports.services {
                    found.extend(ranges(ports, &service.name));
                }
            }
        }
        Some(reach) if reach.direction == Direction::Incoming => match &reach.target {
            Target::Ports(protocol, range) => found.push((*protocol, range.clone(), None)),
            Target::Service(name) => {
                found.extend(ranges(&shared, name));
                if found.is_empty() {
                    found.extend(ranges(&member.incoming, name));
                }
            }
            Target::All => {}
        },
        Some(_) => {}
    }
    for (protocol, ports, service) in found {
        let mut known = open.iter_mut();
        let same = known.find(|known| {
            known.protocol == protocol && known.ports == ports && known.service == service
        });
        match same {
            // Par deux ouvertures : la plus longue compte.
            Some(known) => {
                known.seconds_left = known.seconds_left.zip(seconds_left).map(|(a, b)| a.max(b));
            }
            None => open.push(MemberAccess {
                service,
                protocol,
                ports,
                seconds_left,
            }),
        }
    }
}

type Found = (Protocol, loquet::protocol::PortRange, Option<String>);

/// Les ports d'un service, s'il est parmi ces autorisations.
fn ranges(ports: &Ports, name: &str) -> Vec<Found> {
    let services = ports.services.iter().filter(|service| service.name == name);
    services
        .flat_map(|service| {
            let tcp = service.tcp.iter().map(|range| (Protocol::Tcp, range));
            let udp = service.udp.iter().map(|range| (Protocol::Udp, range));
            tcp.chain(udp)
                .map(|(protocol, range)| (protocol, range.clone(), Some(service.name.clone())))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use loquet::protocol::{PortRange, Reach, Service as Named};

    use super::*;

    fn range(port: u16) -> PortRange {
        PortRange {
            from: port,
            to: port,
        }
    }

    #[test]
    fn a_member_sees_what_is_open_to_them_and_no_more() {
        let game = Named {
            name: "Jeu".to_owned(),
            udp: vec![range(9)],
            ..Named::default()
        };
        let member = |name: &str, port: u16| Member {
            name: name.to_owned(),
            devices: Vec::new(),
            incoming: Ports {
                tcp: vec![range(port)],
                ..Ports::default()
            },
            outgoing: Ports::default(),
        };
        let group = Group {
            name: "amis".to_owned(),
            permanent: false,
            active: true,
            link: None,
            openings: Vec::new(),
            members: vec![member("bob", 1), member("alice", 2)],
            incoming: Access::Only(Ports {
                tcp: vec![range(3)],
                services: vec![game],
                ..Ports::default()
            }),
            outgoing: Access::Only(Ports {
                tcp: vec![range(4)],
                ..Ports::default()
            }),
            sensitive: Vec::new(),
            sensitive_permissions: Vec::new(),
        };
        let bob = &group.members[0];
        let mut open = Vec::new();
        add(&mut open, &group, bob, &Scope::default(), Some(5));
        let ports: Vec<u16> = open.iter().map(|access| access.ports.from).collect();
        assert_eq!(ports, [3, 9, 1]);
        assert_eq!(open[1].service.as_deref(), Some("Jeu"));

        // La plus longue des deux ouvertures, sans doublon.
        let only = |direction, target| Scope {
            member: None,
            permission: Some(Reach { direction, target }),
        };
        let named = only(Direction::Incoming, Target::Service("Jeu".to_owned()));
        add(&mut open, &group, bob, &named, Some(9));
        assert_eq!((open.len(), open[1].seconds_left), (3, Some(9)));
        add(&mut open, &group, bob, &named, None);
        assert_eq!(open[1].seconds_left, None);
        let outgoing = Target::Ports(Protocol::Tcp, range(4));
        add(
            &mut open,
            &group,
            bob,
            &only(Direction::Outgoing, outgoing),
            None,
        );
        assert_eq!(open.len(), 3);
    }
}
