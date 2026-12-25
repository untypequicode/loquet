//! Le test d'accès : la réponse vient des [`grants`] dont le filtrage fait ses règles.

use std::net::IpAddr;

use loquet::{
    check::{AddressCheck, Blocked, Check, Doubt, Question, Verdict},
    protocol::{Access, Device, Group, LinkKind, PortRange, Ports, Protocol, Refusal, Scope},
};

use crate::{
    Config,
    access::{Grant, Via, grants, incoming_ports},
    imports::is_imported,
    links::is_running,
    listening::Listening,
    network::Network,
    openings::Openings,
    store::Store,
};

struct Checker<'a> {
    config: &'a Config,
    openings: &'a Openings,
    network: Network,
    listening: Listening,
    question: &'a Question,
}

/// `openings` : sans ce qui a expiré.
pub fn check(
    config: &Config,
    store: &Store,
    groups: &[Group],
    openings: &Openings,
    locked: bool,
    question: &Question,
) -> Result<Check, Refusal> {
    let mut devices = Vec::new();
    // Ceux que Tailscale ne montre plus.
    let mut not_shared = Vec::new();
    // Les groupes où ce membre n'a pas encore d'adresse.
    let mut without_address = Vec::new();
    for group in groups {
        let mut members = group.members.iter();
        let Some(member) = members.find(|member| member.name == question.member) else {
            continue;
        };
        let listed = member.devices.iter().flat_map(|device| {
            addresses(device).map(|(link, address)| (&device.name, link, address))
        });
        not_shared.extend(member.devices.iter().filter_map(|device| {
            let tailscale = device.tailscale.as_ref()?;
            tailscale
                .addresses
                .is_empty()
                .then_some((group, &device.name))
        }));
        let mut has_none = true;
        for device in listed {
            has_none = false;
            // Un membre peut être dans plusieurs groupes.
            if !devices.contains(&device) {
                devices.push(device);
            }
        }
        if has_none {
            without_address.push(group);
        }
    }
    if devices.is_empty() && without_address.is_empty() {
        return Err(Refusal::UnknownMember(question.member.clone()));
    }

    let network = Network::read(config, store);
    let mut usable = groups.to_vec();
    network.keep_usable(&mut usable);
    let checker = Checker {
        config,
        openings,
        network,
        listening: Listening::read(question)
            .map_err(|error| Refusal::CheckFailed(error.to_string()))?,
        question,
    };

    let cut = (false, Verdict::No(Blocked::Lockdown));
    let member = Scope {
        member: Some(question.member.clone()),
        permission: None,
    };
    let mut found: Vec<_> = without_address
        .into_iter()
        .map(|group| {
            let permitted = checker.allows(&incoming_ports(group, &member));
            let name = group.name.clone();
            (permitted, Verdict::No(Blocked::NoAddress { group: name }))
        })
        .collect();
    found.extend(not_shared.into_iter().map(|(group, device)| {
        let permitted = checker.allows(&incoming_ports(group, &member));
        let device = device.clone();
        (permitted, Verdict::No(Blocked::NotShared { device }))
    }));
    let mut answers = Vec::new();
    for (device, link, address) in devices {
        // Le filtrage ne connaît que les adresses : un groupe compte même si c'est un
        // autre membre qui y a celle-ci.
        let best = groups
            .iter()
            .zip(&usable)
            .filter(|(group, _)| has_address(group, link, address))
            .map(|(group, usable)| checker.in_group(group, usable, link, address))
            .max_by_key(progress)
            .filter(|_| !locked)
            .unwrap_or_else(|| cut.clone());
        found.push(best.clone());
        answers.push(AddressCheck {
            device: device.clone(),
            address: *address,
            via: link,
            verdict: best.1,
        });
    }
    let (_, verdict) = found
        .into_iter()
        .max_by_key(progress)
        .filter(|_| !locked)
        .unwrap_or(cut);
    Ok(Check {
        question: question.clone(),
        verdict,
        addresses: answers,
    })
}

/// Les adresses d'un appareil, sur ses deux liens.
fn addresses(device: &Device) -> impl Iterator<Item = (LinkKind, &IpAddr)> {
    let wireguard = device.addresses.iter();
    let tailscale = device.tailscale.iter().flat_map(|device| &device.addresses);
    wireguard
        .map(|address| (LinkKind::Wireguard, address))
        .chain(tailscale.map(|address| (LinkKind::Tailscale, address)))
}

fn has_address(group: &Group, link: LinkKind, address: &IpAddr) -> bool {
    let mut devices = group.members.iter().flat_map(|member| &member.devices);
    devices.any(|device| addresses(device).any(|known| known == (link, address)))
}

/// De plusieurs groupes ou adresses, on explique celui à qui il manque le moins. Un
/// groupe qui a l'autorisation passe d'abord : l'ouvrir suffirait.
fn progress((permitted, verdict): &(bool, Verdict)) -> (bool, u8) {
    let step = match verdict {
        Verdict::No(blocked) => match blocked {
            Blocked::Lockdown => 0,
            Blocked::NoAddress { .. } => 1,
            Blocked::NotShared { .. } => 2,
            Blocked::NoLink { .. } | Blocked::NoKey { .. } => 3,
            Blocked::LinkStopped { .. } => 4,
            Blocked::GroupOff { .. } => 5,
            Blocked::OpeningExpired { .. } => 6,
            Blocked::NotPermitted => 7,
            Blocked::AddressDisabled { .. } => 8,
            Blocked::NotListening => 9,
            Blocked::ListensElsewhere { .. } => 10,
        },
        Verdict::Unknown(_) => 11,
        Verdict::Yes => 12,
    };
    (*permitted, step)
}

impl Checker<'_> {
    /// Si le groupe a l'autorisation, et ce qu'il donne à cette adresse.
    /// `usable` : le même groupe, sans les adresses désactivées.
    fn in_group(
        &self,
        group: &Group,
        usable: &Group,
        link: LinkKind,
        address: &IpAddr,
    ) -> (bool, Verdict) {
        let name = || group.name.clone();
        let via = match link {
            LinkKind::Wireguard => group.link.clone().map(Via::Wireguard),
            LinkKind::Tailscale => Some(Via::Tailscale),
        };
        let Some(via) = via else {
            return (false, Verdict::No(Blocked::NoLink { group: name() }));
        };
        let whole = Scope::default();
        // Le port d'un partage n'est qu'à ses destinataires, quoi que donnent les autorisations.
        let shares = &self.openings.shares;
        let shared = shares.on_port(self.question.port, std::slice::from_ref(group));
        let shared = shared.filter(|_| self.question.protocol == Protocol::Tcp);
        // La page des membres s'ouvre aussi avec un partage.
        let by_share = shares.grants(std::slice::from_ref(group));
        let has_page = self.is_about_page() && self.gives(&by_share, &via, address);
        let shared = shared.or_else(|| has_page.then_some(by_share));
        let permitted = match &shared {
            Some(shared) => self.gives(shared, &via, address),
            None => self.gives(&grants(group, &whole, None), &via, address),
        };
        let blocked = |reason| (permitted, Verdict::No(reason));

        let Some((interface, own)) = self.config.interface(&via) else {
            return blocked(Blocked::NoLink { group: name() });
        };
        let own: Vec<IpAddr> = own
            .iter()
            .filter(|own| own.is_ipv6() == address.is_ipv6())
            .copied()
            .collect();
        if own.is_empty() {
            return blocked(Blocked::NoAddress { group: name() });
        }

        if let Some(link) = self.config.links.get(interface)
            && link.key_for(address).is_none()
        {
            return blocked(Blocked::NoKey {
                link: interface.to_owned(),
            });
        }

        let granted = |group: &Group| -> Vec<Grant> {
            let always_on = !self.openings.is_restricted_now(group);
            let openings = self.openings.for_group(group);
            let scopes = openings.chain(always_on.then_some(&whole));
            scopes
                .flat_map(|scope| grants(group, scope, None))
                .collect()
        };
        // Un lien importé s'arrête de lui-même quand rien d'ouvert ne l'utilise : la
        // raison est alors plus loin.
        let should_run = !is_imported(interface)
            || permitted && shared.is_some()
            || granted(usable).iter().any(|grant| grant.via == via);
        if should_run && !is_running(interface) {
            return blocked(Blocked::LinkStopped {
                link: interface.to_owned(),
            });
        }

        if shared.is_some() && !permitted {
            return blocked(Blocked::NotPermitted);
        }
        let open = shared.unwrap_or_else(|| granted(group));
        if !self.gives(&open, &via, address) {
            let expired: Vec<Grant> = self
                .openings
                .expired(group)
                .flat_map(|scope| grants(group, scope, None))
                .collect();
            // Sans l'autorisation, seul compte que le membre entier soit ouvert.
            let covers = |grants: &[Grant]| {
                if permitted {
                    self.gives(grants, &via, address)
                } else {
                    let mut grants = grants.iter();
                    grants.any(|grant| {
                        grant.ping && grant.via == via && grant.devices.contains(address)
                    })
                }
            };
            return blocked(if covers(&open) {
                Blocked::NotPermitted
            } else if covers(&expired) {
                Blocked::OpeningExpired { group: name() }
            } else {
                Blocked::GroupOff { group: name() }
            });
        }

        // Rien d'autre que Tailscale ne règle les routes vers ses appareils.
        if link == LinkKind::Wireguard
            && let Some(conflict) = self.network.forbids(group.link.as_deref(), address)
        {
            return blocked(Blocked::AddressDisabled { conflict });
        }
        (true, self.at_service(interface, &own))
    }

    fn gives(&self, grants: &[Grant], via: &Via, address: &IpAddr) -> bool {
        grants.iter().any(|grant| {
            grant.via == *via
                && grant.devices.contains(address)
                && match &grant.incoming {
                    Access::All => true,
                    Access::Only(ports) => {
                        self.allows(ports) || self.is_about_page() && grant.shows_page()
                    }
                }
        })
    }

    fn is_about_page(&self) -> bool {
        let Question { protocol, port, .. } = self.question;
        *protocol == Protocol::Tcp && self.config.member_page == Some(*port)
    }

    /// `ports` : sans nom de service.
    fn allows(&self, ports: &Ports) -> bool {
        let ranges = match self.question.protocol {
            Protocol::Tcp => &ports.tcp,
            Protocol::Udp => &ports.udp,
        };
        let port = PortRange {
            from: self.question.port,
            to: self.question.port,
        };
        ranges.iter().any(|range| range.contains(&port))
    }

    /// Ce que trouve une demande que le filtrage laisse passer.
    fn at_service(&self, link: &str, own: &[IpAddr]) -> Verdict {
        // Une redirection l'emporte sur un service de ce PC.
        if own.iter().any(|own| self.listening.redirects(link, own)) {
            Verdict::Unknown(Doubt::Redirected)
        } else if own.iter().any(|own| self.listening.hears(link, own)) {
            Verdict::Yes
        } else {
            let listening_on = self.listening.addresses();
            Verdict::No(if listening_on.is_empty() {
                Blocked::NotListening
            } else {
                Blocked::ListensElsewhere { listening_on }
            })
        }
    }
}
