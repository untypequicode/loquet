//! Les ouvertures en cours et les groupes permanents fermés. Rien de cela ne survit
//! à un redémarrage.

use std::{collections::BTreeSet, mem, time::Duration};

use loquet::protocol::{
    Group, Lasting, MAX_SECONDS, Opening, Ports, Reach, Refusal, Scope, Target,
};
use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};

use crate::{
    access::{Extent, Grant, check_scope, grants, incoming_ports},
    ports::{common, is_empty},
    services::Catalog,
};

/// Au-delà, un accès sensible est refusé.
pub const MAX_SENSITIVE: Duration = Duration::from_secs(8 * 60 * 60);

const DEFAULT_DURATION: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Openings {
    current: Vec<Current>,
    /// Celles qui ont expiré sans être fermées ni rouvertes, pour le test d'accès.
    #[serde(default)]
    expired: Vec<Current>,
    /// Les groupes permanents fermés, par nom.
    closed: BTreeSet<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Current {
    group: String,
    scope: Scope,
    /// L'échéance, sur l'horloge de [`now`]. Absente jusqu'au redémarrage.
    until: Option<Duration>,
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
        for list in [&mut self.current, &mut self.expired] {
            list.retain(|current| current.group != group.name || current.scope != scope);
        }
        self.current.push(Current {
            group: group.name.clone(),
            scope,
            until,
        });
        Ok(())
    }

    /// Fermer ce qui l'est déjà réussit.
    pub fn close(
        &mut self,
        group: &Group,
        scope: &Scope,
        catalog: &Catalog,
    ) -> Result<(), Refusal> {
        if let Some(Reach { target, .. }) = &scope.permission
            && let Target::Service(name) = target
            && catalog.get(name).is_none()
        {
            return Err(Refusal::UnknownService(name.clone()));
        }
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
        let closed = Extent::new(scope, catalog);
        for list in [&mut self.current, &mut self.expired] {
            list.retain(|current| {
                current.group != group.name
                    || !closed.contains(&Extent::new(&current.scope, catalog))
            });
        }
        let mut left = self.for_group(group);
        if left.any(|scope| closed.overlaps(&Extent::new(scope, catalog))) {
            return Err(Refusal::WiderOpening);
        }
        Ok(())
    }

    /// Les groupes permanents fermés le restent.
    pub fn close_all(&mut self) {
        self.current.clear();
        self.expired.clear();
    }

    pub fn rename(&mut self, group: &str, new_name: &str) {
        for current in self.current.iter_mut().chain(&mut self.expired) {
            if current.group == group {
                new_name.clone_into(&mut current.group);
            }
        }
    }

    /// Met à part ce qui a expiré, et oublie ce dont le groupe, le membre ou l'autorisation
    /// n'existe plus : les recréer ne doit rien rouvrir.
    pub fn prune(&mut self, groups: &[Group], now: Duration) {
        self.closed.retain(|name| {
            groups
                .iter()
                .any(|group| group.permanent && group.name == *name)
        });
        let closed = &self.closed;
        for list in [&mut self.current, &mut self.expired] {
            list.retain(|current| {
                find(groups, &current.group).is_some_and(|group| {
                    // Un groupe permanent actif n'a pas d'ouverture.
                    (!group.permanent || closed.contains(&group.name))
                        && check_scope(group, &current.scope).is_ok()
                })
            });
        }
        let (current, expired): (Vec<_>, Vec<_>) = mem::take(&mut self.current)
            .into_iter()
            .partition(|current| current.until.is_none_or(|until| until > now));
        self.current = current;
        self.expired.extend(expired);
    }

    /// Un accès devenu sensible après son ouverture, par exemple parce que son service
    /// vient d'être marqué, ne garde pas une durée qu'on lui refuserait maintenant.
    pub fn shorten_sensitive(&mut self, groups: &[Group], sensitive: &Ports, now: Duration) {
        let latest = now + MAX_SENSITIVE;
        for current in &mut self.current {
            if current.until.is_none_or(|until| until > latest)
                && find(groups, &current.group).is_some_and(|group| {
                    !group.permanent
                        && !is_empty(&common(&incoming_ports(group, &current.scope), sensitive))
                })
            {
                current.until = Some(latest);
            }
        }
    }

    /// Faux pour un groupe permanent qui n'a pas été fermé.
    pub fn is_restricted_now(&self, group: &Group) -> bool {
        !group.permanent || self.closed.contains(&group.name)
    }

    /// Ce que donnent les ouvertures en cours.
    pub fn grants(&self, groups: &[Group]) -> Vec<Grant> {
        self.each(groups)
            .flat_map(|(group, scope, until)| grants(group, scope, until))
            .collect()
    }

    /// Chaque ouverture : son groupe, sa partie et son échéance.
    pub fn each<'a>(
        &'a self,
        groups: &'a [Group],
    ) -> impl Iterator<Item = (&'a Group, &'a Scope, Option<Duration>)> {
        self.current.iter().filter_map(|current| {
            Some((find(groups, &current.group)?, &current.scope, current.until))
        })
    }

    /// Les ouvertures d'un groupe, au format de `status`.
    pub fn describe(&self, group: &Group, now: Duration) -> Vec<Opening> {
        let current = self.current.iter();
        current
            .filter(|current| current.group == group.name)
            .filter_map(|current| {
                let seconds_left = match current.until {
                    Some(until) => {
                        let left = until.checked_sub(now).filter(|left| !left.is_zero())?;
                        Some(left.as_secs() + u64::from(left.subsec_nanos() > 0))
                    }
                    None => None,
                };
                Some(Opening {
                    scope: current.scope.clone(),
                    seconds_left,
                })
            })
            .collect()
    }

    /// Ce qui est ouvert dans un groupe.
    pub fn for_group(&self, group: &Group) -> impl Iterator<Item = &Scope> {
        scopes(&self.current, group)
    }

    /// Ce qui l'était, et a expiré.
    pub fn expired(&self, group: &Group) -> impl Iterator<Item = &Scope> {
        scopes(&self.expired, group)
    }
}

fn scopes<'a>(list: &'a [Current], group: &Group) -> impl Iterator<Item = &'a Scope> {
    let of_group = list.iter().filter(|current| current.group == group.name);
    of_group.map(|current| &current.scope)
}

/// Le groupe de ce nom. Les groupes limités sont avant ceux de NixOS, comme dans
/// [`crate::store::Store`].
pub fn find<'a>(groups: &'a [Group], name: &str) -> Option<&'a Group> {
    groups.iter().find(|group| group.name == name)
}
