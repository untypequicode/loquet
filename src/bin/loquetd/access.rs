//! Le calcul de qui peut joindre quoi, à partir des groupes et de ce qui est ouvert.

use std::{net::IpAddr, time::Duration};

use loquet::protocol::{Access, Direction, Group, Ports, Protocol, Reach, Refusal, Scope, Target};

/// Ce que des appareils peuvent échanger avec ce PC par un lien.
pub struct Grant {
    pub link: String,
    pub devices: Vec<IpAddr>,
    pub incoming: Access,
    pub outgoing: Access,
    /// L'échéance, sur l'horloge de [`crate::openings::now`].
    pub until: Option<Duration>,
}

/// Tout ce que donne cette partie du groupe quand elle est ouverte.
pub fn grants(group: &Group, scope: &Scope, until: Option<Duration>) -> Vec<Grant> {
    let Some(link) = &group.link else {
        return Vec::new();
    };
    let members: Vec<_> = group
        .members
        .iter()
        .filter(|member| {
            scope
                .member
                .as_ref()
                .is_none_or(|name| *name == member.name)
        })
        .collect();
    let addresses = |member: &loquet::protocol::Member| -> Vec<IpAddr> {
        let devices = member.devices.iter();
        devices
            .flat_map(|device| device.addresses.clone())
            .collect()
    };
    let grant = |devices, incoming: &Access, outgoing: &Access| Grant {
        link: link.clone(),
        devices,
        incoming: narrow(incoming, Direction::Incoming, scope),
        outgoing: narrow(outgoing, Direction::Outgoing, scope),
        until,
    };

    let everyone = members.iter().flat_map(|member| addresses(member));
    let mut grants = vec![grant(everyone.collect(), &group.incoming, &group.outgoing)];
    grants.extend(members.iter().map(|member| {
        let incoming = Access::Only(member.incoming.clone());
        let outgoing = Access::Only(member.outgoing.clone());
        grant(addresses(member), &incoming, &outgoing)
    }));

    let mut first = true;
    grants.retain(|grant| {
        // Un groupe actif sans aucun port permet encore le ping.
        let pings = std::mem::take(&mut first) && scope.permission.is_none();
        let is_empty = |access: &Access| *access == Access::Only(Ports::default());
        !grant.devices.is_empty()
            && (pings || !is_empty(&grant.incoming) || !is_empty(&grant.outgoing))
    });
    grants
}

/// Vérifie que le groupe contient bien ce membre et cette autorisation.
pub fn check_scope(group: &Group, scope: &Scope) -> Result<(), Refusal> {
    let member = match &scope.member {
        Some(name) => Some(
            group
                .members
                .iter()
                .find(|member| member.name == *name)
                .ok_or_else(|| Refusal::NotMember(name.clone()))?,
        ),
        None => None,
    };
    let Some(Reach { direction, target }) = &scope.permission else {
        return Ok(());
    };
    let (shared, own) = match direction {
        Direction::Incoming => (&group.incoming, member.map(|member| &member.incoming)),
        Direction::Outgoing => (&group.outgoing, member.map(|member| &member.outgoing)),
    };
    let allowed = allows(shared, target)
        || own.is_some_and(|ports| allows(&Access::Only(ports.clone()), target));
    if allowed {
        Ok(())
    } else {
        Err(Refusal::UnknownPermission)
    }
}

fn narrow(access: &Access, direction: Direction, scope: &Scope) -> Access {
    match &scope.permission {
        None => access.clone(),
        Some(reach) if reach.direction == direction && allows(access, &reach.target) => {
            match &reach.target {
                Target::All => Access::All,
                Target::Ports(protocol, range) => {
                    let mut ports = Ports::default();
                    match protocol {
                        Protocol::Tcp => ports.tcp.push(range.clone()),
                        Protocol::Udp => ports.udp.push(range.clone()),
                    }
                    Access::Only(ports)
                }
            }
        }
        Some(_) => Access::Only(Ports::default()),
    }
}

/// Vrai si une même autorisation couvre toute la cible.
fn allows(access: &Access, target: &Target) -> bool {
    match (access, target) {
        (Access::All, _) => true,
        (Access::Only(_), Target::All) => false,
        (Access::Only(ports), Target::Ports(protocol, range)) => {
            let ranges = match protocol {
                Protocol::Tcp => &ports.tcp,
                Protocol::Udp => &ports.udp,
            };
            ranges
                .iter()
                .any(|allowed| allowed.from <= range.from && range.to <= allowed.to)
        }
    }
}

/// Vrai si `outer` comprend tout `inner`.
pub fn contains(outer: &Scope, inner: &Scope) -> bool {
    let member = outer.member.is_none() || outer.member == inner.member;
    let permission = match (&outer.permission, &inner.permission) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(outer), Some(inner)) => {
            outer.direction == inner.direction
                && match (&outer.target, &inner.target) {
                    (Target::All, _) => true,
                    (_, Target::All) => false,
                    (Target::Ports(p, a), Target::Ports(q, b)) => {
                        p == q && a.from <= b.from && b.to <= a.to
                    }
                }
        }
    };
    member && permission
}

/// Vrai si les deux ont quelque chose en commun.
pub fn overlap(a: &Scope, b: &Scope) -> bool {
    let member = a.member.is_none() || b.member.is_none() || a.member == b.member;
    let permission = match (&a.permission, &b.permission) {
        (Some(a), Some(b)) => {
            a.direction == b.direction
                && match (&a.target, &b.target) {
                    (Target::Ports(p, a), Target::Ports(q, b)) => {
                        p == q && a.from <= b.to && b.from <= a.to
                    }
                    _ => true,
                }
        }
        _ => true,
    };
    member && permission
}
