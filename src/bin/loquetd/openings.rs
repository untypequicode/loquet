//! Les ouvertures en cours et les groupes permanents fermés. Rien de cela ne survit
//! à un redémarrage.

use std::{collections::BTreeSet, time::Duration};

use loquet::protocol::{Group, Lasting, MAX_SECONDS, Opening, Refusal, Scope};
use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};

use crate::access::{Grant, check_scope, contains, grants, overlap};

const DEFAULT_DURATION: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Openings {
    current: Vec<Current>,
    /// Les groupes permanents fermés, par nom.
    closed: BTreeSet<String>,
    #[serde(default)]
    last_id: u64,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Current {
    /// Voir [`Opening::id`].
    #[serde(default)]
    id: u64,
    group: String,
    scope: Scope,
    /// L'échéance, sur l'horloge de [`now`]. Absente jusqu'au redémarrage.
    until: Option<Duration>,
    /// Voir [`Opening::seconds_given`].
    #[serde(default)]
    given: Option<Duration>,
}

/// Le temps depuis le démarrage, veille comprise. Régler l'heure ne le change pas.
pub fn now() -> Duration {
    let time = clock_gettime(ClockId::Boottime);
    Duration::new(time.tv_sec.unsigned_abs(), time.tv_nsec as u32)
}

impl Openings {
    pub fn open(
        &mut self,
        group: &Group,
        scope: Scope,
        lasting: Lasting,
        now: Duration,
    ) -> Result<(), Refusal> {
        if group.permanent {
            if !self.closed.contains(&group.name) {
                return Err(Refusal::AlwaysOpen(group.name.clone()));
            }
            if scope == Scope::default() && !matches!(lasting, Lasting::Seconds(_)) {
                self.closed.remove(&group.name);
                self.current.retain(|current| current.group != group.name);
                return Ok(());
            }
        }
        check_scope(group, &scope)?;
        if group.link.is_none() {
            return Err(Refusal::NoLink(group.name.clone()));
        }
        let until = match lasting {
            Lasting::Default => Some(now + DEFAULT_DURATION),
            Lasting::Seconds(seconds) => Some(now + Duration::from_secs(seconds.min(MAX_SECONDS))),
            Lasting::UntilReboot => None,
        };
        // Ouvrir à nouveau remplace la durée.
        self.current
            .retain(|current| current.group != group.name || current.scope != scope);
        self.last_id += 1;
        self.current.push(Current {
            id: self.last_id,
            group: group.name.clone(),
            scope,
            until,
            given: until.map(|until| until - now),
        });
        Ok(())
    }

    /// `expected` : le numéro que l'ouverture doit encore porter.
    pub fn extend(
        &mut self,
        group: &Group,
        scope: &Scope,
        expected: Option<u64>,
        seconds: u64,
        now: Duration,
    ) -> Result<(), Refusal> {
        if !self.is_restricted_now(group) {
            return Err(Refusal::AlwaysOpen(group.name.clone()));
        }
        let current = self
            .current
            .iter_mut()
            .find(|current| current.group == group.name && current.scope == *scope)
            .filter(|current| expected.is_none_or(|id| id == current.id))
            .ok_or(Refusal::NotOpen)?;
        let until = current.until.ok_or(Refusal::NoEnd)?;
        // L'accès est déjà coupé, même si l'ouverture n'est pas encore oubliée.
        if until <= now {
            return Err(Refusal::NotOpen);
        }
        let longest = now + Duration::from_secs(MAX_SECONDS);
        let until = until
            .saturating_add(Duration::from_secs(seconds))
            .min(longest);
        self.last_id += 1;
        current.id = self.last_id;
        current.until = Some(until);
        current.given = Some(until - now);
        Ok(())
    }

    /// Fermer ce qui l'est déjà réussit.
    pub fn close(&mut self, group: &Group, scope: &Scope) -> Result<(), Refusal> {
        check_scope(
            group,
            &Scope {
                member: scope.member.clone(),
                permission: None,
            },
        )?;
        if group.permanent && !self.closed.contains(&group.name) {
            if *scope != Scope::default() {
                return Err(Refusal::WiderOpening);
            }
            self.closed.insert(group.name.clone());
        }
        self.current
            .retain(|current| current.group != group.name || !contains(scope, &current.scope));
        let mut left = self.for_group(group);
        if left.any(|current| overlap(scope, &current.scope)) {
            return Err(Refusal::WiderOpening);
        }
        Ok(())
    }

    pub fn rename(&mut self, group: &str, new_name: &str) {
        for current in &mut self.current {
            if current.group == group {
                new_name.clone_into(&mut current.group);
            }
        }
    }

    /// Oublie ce qui a expiré, et ce dont le groupe, le membre ou l'autorisation
    /// n'existe plus : les recréer ne doit rien rouvrir.
    pub fn prune(&mut self, groups: &[Group], now: Duration) {
        self.closed.retain(|name| {
            groups
                .iter()
                .any(|group| group.permanent && group.name == *name)
        });
        let closed = &self.closed;
        self.current.retain(|current| {
            current.until.is_none_or(|until| until > now)
                && find(groups, &current.group).is_some_and(|group| {
                    // Un groupe permanent actif n'a pas d'ouverture.
                    (!group.permanent || closed.contains(&group.name))
                        && check_scope(group, &current.scope).is_ok()
                })
        });
    }

    /// Faux pour un groupe permanent qui n'a pas été fermé.
    pub fn is_restricted_now(&self, group: &Group) -> bool {
        !group.permanent || self.closed.contains(&group.name)
    }

    /// Ce que donnent les ouvertures en cours.
    pub fn grants(&self, groups: &[Group]) -> Vec<Grant> {
        self.current
            .iter()
            .filter_map(|current| Some((find(groups, &current.group)?, current)))
            .flat_map(|(group, current)| grants(group, &current.scope, current.until))
            .collect()
    }

    /// Les ouvertures d'un groupe, au format de `status`.
    pub fn describe(&self, group: &Group, now: Duration) -> Vec<Opening> {
        self.for_group(group)
            .filter_map(|current| {
                let seconds_left = match current.until {
                    Some(until) => {
                        let left = until.checked_sub(now).filter(|left| !left.is_zero())?;
                        Some(left.as_secs() + u64::from(left.subsec_nanos() > 0))
                    }
                    None => None,
                };
                Some(Opening {
                    id: current.id,
                    scope: current.scope.clone(),
                    seconds_left,
                    seconds_given: current.given.map(|given| given.as_secs()),
                })
            })
            .collect()
    }

    fn for_group(&self, group: &Group) -> impl Iterator<Item = &Current> {
        self.current
            .iter()
            .filter(|current| current.group == group.name)
    }
}

/// Le groupe de ce nom. Les groupes limités sont avant ceux de NixOS, comme dans
/// [`crate::store::Store`].
pub fn find<'a>(groups: &'a [Group], name: &str) -> Option<&'a Group> {
    groups.iter().find(|group| group.name == name)
}
