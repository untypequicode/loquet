//! Le test d'accès : la réponse vient des [`grants`] dont le filtrage fait ses règles.

use std::net::IpAddr;

use loquet::{
    check::{AddressCheck, Blocked, Check, Doubt, Question, Verdict},
    protocol::{Access, Group, PortRange, Ports, Protocol, Refusal, Scope},
};

use crate::{
    Config,
    access::{Grant, grants, incoming_ports},
    imports::is_imported,
    links::is_running,
    listening::Listening,
    network::Network,
    openings::Openings,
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
    groups: &[Group],
    openings: &Openings,
    locked: bool,
    question: &Question,
) -> Result<Check, Refusal> {
    let mut devices = Vec::new();
    // Les groupes où ce membre n'a pas encore d'adresse.
    let mut without_address = Vec::new();
    for group in groups {
        let mut members = group.members.iter();
        let Some(member) = members.find(|member| member.name == question.member) else {
            continue;
        };
        let listed = member.devices.iter().flat_map(|device| {
            let addresses = device.addresses.iter();
            addresses.map(|address| (&device.name, address))
        });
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

    let network = Network::read(&config.links);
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
    let mut addresses = Vec::new();
    for (device, address) in devices {
        // Le filtrage ne connaît que les adresses : un groupe compte même si c'est un
        // autre membre qui y a celle-ci.
        let best = groups
            .iter()
            .zip(&usable)
            .filter(|(group, _)| has_address(group, address))
            .map(|(group, usable)| checker.in_group(group, usable, address))
            .max_by_key(progress)
            .filter(|_| !locked)
            .unwrap_or_else(|| cut.clone());
        found.push(best.clone());
        addresses.push(AddressCheck {
            device: device.clone(),
            address: *address,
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
        addresses,
    })
}

fn has_address(group: &Group, address: &IpAddr) -> bool {
    let mut devices = group.members.iter().flat_map(|member| &member.devices);
    devices.any(|device| device.addresses.contains(address))
}

/// De plusieurs groupes ou adresses, on explique celui à qui il manque le moins. Un
/// groupe qui a l'autorisation passe d'abord : l'ouvrir suffirait.
fn progress((permitted, verdict): &(bool, Verdict)) -> (bool, u8) {
    let step = match verdict {
        Verdict::No(blocked) => match blocked {
            Blocked::Lockdown => 0,
            Blocked::NoAddress { .. } => 1,
            Blocked::NoLink { .. } => 2,
            Blocked::LinkStopped { .. } => 3,
            Blocked::GroupOff { .. } => 4,
            Blocked::OpeningExpired { .. } => 5,
            Blocked::NotPermitted => 6,
            Blocked::AddressDisabled { .. } => 7,
            Blocked::NotListening => 8,
            Blocked::ListensElsewhere { .. } => 9,
        },
        Verdict::Unknown(_) => 10,
        Verdict::Yes => 11,
    };
    (*permitted, step)
}

impl Checker<'_> {
    /// Si le groupe a l'autorisation, et ce qu'il donne à cette adresse.
    /// `usable` : le même groupe, sans les adresses désactivées.
    fn in_group(&self, group: &Group, usable: &Group, address: &IpAddr) -> (bool, Verdict) {
        let whole = Scope::default();
        let permitted = self.gives(&grants(group, &whole, None), address);
        let blocked = |reason| (permitted, Verdict::No(reason));
        let name = || group.name.clone();

        let link = group.link.as_ref();
        let Some((link_name, link)) = link.and_then(|name| self.config.links.get_key_value(name))
        else {
            return blocked(Blocked::NoLink { group: name() });
        };
        let own: Vec<IpAddr> = link
            .addresses
            .iter()
            .filter(|own| own.is_ipv6() == address.is_ipv6())
            .copied()
            .collect();
        if own.is_empty() {
            return blocked(Blocked::NoAddress { group: name() });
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
        let should_run = !is_imported(link_name) || !granted(usable).is_empty();
        if should_run && !is_running(link_name) {
            return blocked(Blocked::LinkStopped {
                link: link_name.clone(),
            });
        }

        let open = granted(group);
        if !self.gives(&open, address) {
            let expired: Vec<Grant> = self
                .openings
                .expired(group)
                .flat_map(|scope| grants(group, scope, None))
                .collect();
            // Sans l'autorisation, seul compte que le membre entier soit ouvert.
            let covers = |grants: &[Grant]| {
                if permitted {
                    self.gives(grants, address)
                } else {
                    let mut grants = grants.iter();
                    grants.any(|grant| grant.ping && grant.devices.contains(address))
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

        if let Some(conflict) = self.network.forbids(address) {
            return blocked(Blocked::AddressDisabled { conflict });
        }
        (true, self.at_service(link_name, &own))
    }

    fn gives(&self, grants: &[Grant], address: &IpAddr) -> bool {
        grants.iter().any(|grant| {
            grant.devices.contains(address)
                && match &grant.incoming {
                    Access::All => true,
                    Access::Only(ports) => self.allows(ports),
                }
        })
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
