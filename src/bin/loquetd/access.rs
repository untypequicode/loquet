//! Le calcul de qui peut joindre quoi, à partir des groupes et de ce qui est ouvert.

use std::{net::IpAddr, time::Duration};

use loquet::protocol::{
    Access, Direction, Group, Member, PortRange, Ports, Protocol, Reach, Refusal, Scope,
    TailscaleDevice, Target,
};

use crate::{
    ports::{common, flat, is_empty, single, without},
    services::Catalog,
};

/// Un lien par lequel un groupe est joint.
#[derive(Clone, PartialEq)]
pub enum Via {
    Wireguard(String),
    Tailscale,
}

/// Ce que des appareils peuvent échanger avec ce PC par un lien.
pub struct Grant {
    pub via: Via,
    pub devices: Vec<IpAddr>,
    /// Les appareils Tailscale concernés, même ceux qui n'ont pas d'adresse en ce moment :
    /// ils en retrouveront une sans rien demander.
    pub attached: Vec<TailscaleDevice>,
    /// Sans nom de service : seulement des ports.
    pub incoming: Access,
    pub outgoing: Access,
    /// Le ping, permis dans les deux sens sauf pour une seule autorisation.
    pub ping: bool,
    /// Vrai si un échange né sur ce lien ne doit jamais continuer ailleurs.
    pub stays_on_link: bool,
    /// L'échéance, sur l'horloge de [`crate::openings::now`].
    pub until: Option<Duration>,
}

impl Grant {
    /// Vrai si ces appareils joignent quelque chose ici, donc aussi la page des membres. Pas
    /// Mes PC, à qui tout est ouvert.
    pub fn shows_page(&self) -> bool {
        match &self.incoming {
            Access::All => false,
            Access::Only(ports) => self.ping || !is_empty(ports),
        }
    }
}

/// Tout ce que donne cette partie du groupe quand elle est ouverte. La même chose par
/// chaque lien : seules les adresses changent.
pub fn grants(group: &Group, scope: &Scope, until: Option<Duration>) -> Vec<Grant> {
    let wireguard = group.link.clone().map(Via::Wireguard);
    let links = wireguard.into_iter().chain([Via::Tailscale]);
    links
        .flat_map(|via| grants_by(via, group, scope, until))
        .collect()
}

fn grants_by(via: Via, group: &Group, scope: &Scope, until: Option<Duration>) -> Vec<Grant> {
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
    let addresses = |member: &Member| -> Vec<IpAddr> {
        let devices = member.devices.iter();
        let addresses = devices.filter_map(|device| match via {
            Via::Wireguard(_) => Some(&device.addresses),
            Via::Tailscale => device.tailscale.as_ref().map(|device| &device.addresses),
        });
        addresses.flatten().copied().collect()
    };
    let attached = |member: &Member| -> Vec<TailscaleDevice> {
        let devices = member.devices.iter().filter(|_| via == Via::Tailscale);
        devices
            .filter_map(|device| device.tailscale.clone())
            .collect()
    };
    let grant = |members: &[&Member], incoming: &Access, outgoing: &Access| Grant {
        via: via.clone(),
        devices: members
            .iter()
            .flat_map(|member| addresses(member))
            .collect(),
        attached: members.iter().flat_map(|member| attached(member)).collect(),
        incoming: narrow(incoming, Direction::Incoming, scope),
        outgoing: narrow(outgoing, Direction::Outgoing, scope),
        ping: scope.permission.is_none(),
        stays_on_link: true,
        until,
    };

    let mut grants = vec![grant(&members, &group.incoming, &group.outgoing)];
    grants.extend(members.iter().map(|member| {
        let incoming = Access::Only(member.incoming.clone());
        let outgoing = Access::Only(member.outgoing.clone());
        grant(&[*member], &incoming, &outgoing)
    }));

    let mut first = true;
    grants.retain(|grant| {
        // Un groupe actif sans aucun port permet encore le ping.
        let pings = std::mem::take(&mut first) && grant.ping;
        let is_empty = |access: &Access| *access == Access::Only(Ports::default());
        !(grant.devices.is_empty() && grant.attached.is_empty())
            && (pings || !is_empty(&grant.incoming) || !is_empty(&grant.outgoing))
    });
    grants
}

/// Les ports de ce PC que cette partie du groupe donne quand elle est ouverte, même
/// si aucun appareil n'est encore là pour les joindre.
pub fn incoming_ports(group: &Group, scope: &Scope) -> Ports {
    let members = group.members.iter().filter(|member| {
        let only = scope.member.as_ref();
        only.is_none_or(|name| *name == member.name)
    });
    let own = members.map(|member| Access::Only(member.incoming.clone()));
    let mut all = Ports::default();
    for access in own.chain([group.incoming.clone()]) {
        let ports = match narrow(&access, Direction::Incoming, scope) {
            Access::Only(ports) => ports,
            Access::All => everything(),
        };
        all.tcp.extend(ports.tcp);
        all.udp.extend(ports.udp);
    }
    all
}

/// Tous les ports.
pub fn everything() -> Ports {
    let range = PortRange {
        from: 0,
        to: u16::MAX,
    };
    Ports {
        tcp: vec![range.clone()],
        udp: vec![range],
        services: Vec::new(),
    }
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
        None => match access {
            Access::All => Access::All,
            Access::Only(ports) => Access::Only(flat(ports)),
        },
        Some(reach) if reach.direction == direction && allows(access, &reach.target) => {
            match &reach.target {
                Target::All => Access::All,
                Target::Ports(protocol, range) => Access::Only(single(*protocol, range)),
                Target::Service(name) => Access::Only(service_ports(access, name)),
            }
        }
        Some(_) => Access::Only(Ports::default()),
    }
}

fn service_ports(access: &Access, name: &str) -> Ports {
    let mut ports = Ports::default();
    if let Access::Only(allowed) = access {
        let named = allowed.services.iter().filter(|other| other.name == name);
        ports.services.extend(named.cloned());
    }
    flat(&ports)
}

/// Vrai si une même autorisation couvre toute la cible.
fn allows(access: &Access, target: &Target) -> bool {
    match (access, target) {
        // Un service n'est ouvert seul que là où il est autorisé par son nom.
        (Access::All, target) => !matches!(target, Target::Service(_)),
        (Access::Only(_), Target::All) => false,
        (Access::Only(ports), Target::Service(name)) => {
            ports.services.iter().any(|service| service.name == *name)
        }
        (Access::Only(ports), Target::Ports(protocol, range)) => {
            let ports = flat(ports);
            let ranges = match protocol {
                Protocol::Tcp => &ports.tcp,
                Protocol::Udp => &ports.udp,
            };
            ranges.iter().any(|allowed| allowed.contains(range))
        }
    }
}

/// Une partie d'un groupe, dont les noms de services sont devenus des ports : fermer
/// un port doit aussi voir les services qui le contiennent, et inversement.
pub struct Extent<'a> {
    member: Option<&'a str>,
    permission: Option<(Direction, Access)>,
}

impl<'a> Extent<'a> {
    pub fn new(scope: &'a Scope, catalog: &Catalog) -> Self {
        let permission = scope.permission.as_ref().map(|reach| {
            let access = match &reach.target {
                Target::All => Access::All,
                Target::Ports(protocol, range) => Access::Only(single(*protocol, range)),
                Target::Service(name) => Access::Only(catalog.ports(name)),
            };
            (reach.direction, access)
        });
        Self {
            member: scope.member.as_deref(),
            permission,
        }
    }

    /// Vrai si `self` comprend tout `inner`.
    pub fn contains(&self, inner: &Self) -> bool {
        let member = self.member.is_none() || self.member == inner.member;
        let permission = match (&self.permission, &inner.permission) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some((side, outer)), Some((other_side, inner))) => {
                side == other_side
                    && match (outer, inner) {
                        (Access::All, _) => true,
                        (_, Access::All) => false,
                        (Access::Only(a), Access::Only(b)) => is_empty(&without(b, a)),
                    }
            }
        };
        member && permission
    }

    /// Vrai si les deux ont quelque chose en commun.
    pub fn overlaps(&self, other: &Self) -> bool {
        let member = self.member.is_none() || other.member.is_none() || self.member == other.member;
        let permission = match (&self.permission, &other.permission) {
            (Some((side, a)), Some((other_side, b))) => {
                side == other_side
                    && match (a, b) {
                        (Access::Only(a), Access::Only(b)) => !is_empty(&common(a, b)),
                        _ => true,
                    }
            }
            _ => true,
        };
        member && permission
    }
}
