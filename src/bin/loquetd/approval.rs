//! Ce qu'un mot de passe doit approuver. On compare les groupes avant et après le
//! changement : aucune façon de demander un accès sensible n'y échappe.

use std::{collections::BTreeMap, net::IpAddr, time::Duration};

use loquet::protocol::{
    Access, Change, Group, Lasting, Ports, Refusal, Request, Scope, TailscaleDevice,
};

use crate::{
    access::{Via, everything, grants, incoming_ports},
    openings::{MAX_SENSITIVE, Openings, find},
    polkit::Action,
    ports::{common, is_empty, without},
    services::Catalog,
};

/// Seul l'entrant compte : un accès sensible est un accès à ce PC.
#[derive(Default)]
pub struct Approval {
    lifts_lockdown: bool,
    /// Le nom et le numéro du groupe où entre un nouveau membre.
    pub new_member_in: Option<(String, Option<u64>)>,
    /// Les ports sensibles d'une ouverture, même si personne ne peut encore les joindre.
    opened: Ports,
    exposed: Vec<Exposure>,
    /// Les services qui perdent leur marqueur, et les ports concernés.
    unmarked: BTreeMap<String, Ports>,
    /// Les services sensibles concernés, à afficher.
    pub sensitive: Vec<String>,
}

/// Des ports sensibles de ce PC qu'une ouverture laisse joindre à un appareil.
struct Exposure {
    group: String,
    scope: Scope,
    via: Via,
    device: Reached,
    ports: Ports,
    until: Option<Duration>,
}

/// Un appareil Tailscale peut changer d'adresse, ou disparaître un moment : on approuve
/// l'appareil lui-même.
#[derive(PartialEq)]
enum Reached {
    Address(IpAddr),
    Tailscale { id: String, account_id: i64 },
}

/// De quoi juger un changement, avant ou après lui.
pub struct Snapshot<'a> {
    pub groups: Vec<Group>,
    pub openings: &'a Openings,
    pub catalog: Catalog,
}

impl Approval {
    /// Ce que la demande ajoute de sensible, ou pourquoi elle est refusée même avec le
    /// mot de passe.
    pub fn needed(
        request: &Request,
        before: &Snapshot,
        after: &Snapshot,
        now: Duration,
    ) -> Result<Self, Refusal> {
        let sensitive = after.catalog.sensitive_ports();
        let mut needed = Self::default();
        match request {
            // À chaque fois, même si une autre ouverture donne déjà cet accès.
            Request::Open {
                group,
                scope,
                lasting,
            } => {
                let Some(group) = find(&after.groups, group) else {
                    return Ok(needed);
                };
                needed.opened = common(&incoming_ports(group, scope), &sensitive);
                let too_long = match lasting {
                    Lasting::Default => false,
                    Lasting::Seconds(seconds) => Duration::from_secs(*seconds) > MAX_SENSITIVE,
                    Lasting::UntilReboot => true,
                };
                if too_long && !group.permanent && !is_empty(&needed.opened) {
                    return Err(Refusal::SensitiveTooLong(needed.names(&after.catalog)));
                }
                // La durée est dans la demande : elle ne changera pas pendant l'attente.
                needed.exposed = exposures(group, scope, None, &sensitive);
            }
            // Comme une ouverture, mais la limite compte depuis le début.
            Request::Extend { group, scope, .. } => {
                let Some(group) = find(&after.groups, group) else {
                    return Ok(needed);
                };
                needed.opened = common(&incoming_ports(group, scope), &sensitive);
                if !group.permanent
                    && !is_empty(&needed.opened)
                    && after.openings.is_too_long_for_sensitive(&group.name, scope)
                {
                    return Err(Refusal::SensitiveTooLong(needed.names(&after.catalog)));
                }
                needed.exposed = exposures(group, scope, None, &sensitive);
            }
            // Le même groupe, sous un autre nom.
            Request::Change(Change::GroupRename { .. }) => {}
            // Un lien ajouté ou retiré peut devenir celui d'un groupe qui n'en a pas choisi.
            // Un membre invité peut déjà avoir des appareils.
            Request::Change(_)
            | Request::Import { .. }
            | Request::LinkRemove { .. }
            | Request::RelayInvite { .. }
            | Request::RelayJoin { .. }
            | Request::PhoneAdd { .. } => {
                needed.exposed =
                    uncovered(after.exposures(&sensitive), &before.exposures(&sensitive));
                let mut exposed = needed.exposed.iter();
                if exposed.any(|e| e.until.is_none_or(|until| until > now + MAX_SENSITIVE)) {
                    return Err(Refusal::SensitiveTooLong(needed.names(&after.catalog)));
                }
                needed.unmarked = unmarked(&before.catalog, &after.catalog);
            }
            Request::LiftLockdown => needed.lifts_lockdown = true,
            _ => {}
        }
        needed.sensitive = needed.names(&after.catalog);
        Ok(needed)
    }

    /// Vrai si ce mot de passe suffit pour tout `needed`.
    pub fn covers(&self, needed: &Self) -> bool {
        (!needed.lifts_lockdown || self.lifts_lockdown)
            && (needed.new_member_in.is_none() || needed.new_member_in == self.new_member_in)
            && is_empty(&without(&needed.opened, &self.opened))
            && needed
                .exposed
                .iter()
                .all(|exposure| exposure.is_covered(&self.exposed))
            && needed.unmarked.iter().all(|(name, ports)| {
                let approved = self.unmarked.get(name);
                approved.is_some_and(|approved| is_empty(&without(ports, approved)))
            })
    }

    pub fn action(&self) -> Action {
        if self.lifts_lockdown {
            Action::LiftLockdown
        } else if !is_empty(&self.opened) || !self.exposed.is_empty() {
            Action::OpenSensitive
        } else if !self.unmarked.is_empty() {
            Action::UnmarkSensitive
        } else {
            Action::AddMember
        }
    }

    fn names(&self, catalog: &Catalog) -> Vec<String> {
        let mut ports = self.opened.clone();
        for exposure in &self.exposed {
            ports.tcp.extend_from_slice(&exposure.ports.tcp);
            ports.udp.extend_from_slice(&exposure.ports.udp);
        }
        let mut names = catalog.sensitive_names(&ports);
        names.extend(self.unmarked.keys().cloned());
        names
    }
}

impl Snapshot<'_> {
    fn exposures(&self, sensitive: &Ports) -> Vec<Exposure> {
        self.openings
            .each(&self.groups)
            .flat_map(|(group, scope, until)| exposures(group, scope, until, sensitive))
            .collect()
    }
}

fn exposures(
    group: &Group,
    scope: &Scope,
    until: Option<Duration>,
    sensitive: &Ports,
) -> Vec<Exposure> {
    let mut exposures = Vec::new();
    for grant in grants(group, scope, until) {
        let ports = match &grant.incoming {
            Access::All => everything(),
            Access::Only(ports) => ports.clone(),
        };
        let ports = common(&ports, sensitive);
        if is_empty(&ports) {
            continue;
        }
        let devices: Vec<Reached> = match grant.via {
            Via::Wireguard(_) => grant
                .devices
                .iter()
                .copied()
                .map(Reached::Address)
                .collect(),
            Via::Tailscale => {
                let attached = grant.attached.into_iter();
                let identity = |device: TailscaleDevice| Reached::Tailscale {
                    id: device.id,
                    account_id: device.account_id,
                };
                attached.map(identity).collect()
            }
        };
        exposures.extend(devices.into_iter().map(|device| Exposure {
            group: group.name.clone(),
            scope: scope.clone(),
            via: grant.via.clone(),
            device,
            ports: ports.clone(),
            until,
        }));
    }
    exposures
}

impl Exposure {
    /// Chaque ouverture compte à part : en fermer une ne doit pas laisser dans une autre
    /// un accès que personne n'a approuvé.
    fn is_covered(&self, known: &[Self]) -> bool {
        let mut left = self.ports.clone();
        for other in known {
            let lasts = match (other.until, self.until) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(other), Some(own)) => other >= own,
            };
            if lasts
                && other.group == self.group
                && other.scope == self.scope
                && other.via == self.via
                && other.device == self.device
            {
                left = without(&left, &other.ports);
            }
        }
        is_empty(&left)
    }
}

fn uncovered(mut exposures: Vec<Exposure>, known: &[Exposure]) -> Vec<Exposure> {
    exposures.retain(|exposure| !exposure.is_covered(known));
    exposures
}

/// Retirer un service sensible ou l'un de ses ports lui retire aussi son marqueur.
fn unmarked(before: &Catalog, after: &Catalog) -> BTreeMap<String, Ports> {
    let sensitive = before.all().filter(|service| service.sensitive);
    sensitive
        .filter_map(|service| {
            let still = after.get(&service.name).filter(|after| after.sensitive);
            let kept = still
                .map(|_| after.ports(&service.name))
                .unwrap_or_default();
            let lost = without(&before.ports(&service.name), &kept);
            (!is_empty(&lost)).then(|| (service.name.clone(), lost))
        })
        .collect()
}
