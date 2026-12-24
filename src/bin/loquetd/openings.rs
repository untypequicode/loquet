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
    shares::Shares,
};

/// Au-delà, un accès sensible est refusé.
pub const MAX_SENSITIVE: Duration = Duration::from_secs(8 * 60 * 60);

const DEFAULT_DURATION: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Openings {
    current: Vec<Current>,
    /// Celles qui ont expiré sans être fermées ni rouvertes, pour le test d'accès.
    #[serde(default)]
    expired: Vec<Current>,
    /// Les groupes permanents fermés, par nom.
    closed: BTreeSet<String>,
    #[serde(default)]
    last_id: u64,
    #[serde(default)]
    pub shares: Shares,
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
    /// Le début, que les prolongations ne changent pas. Sans lui, le démarrage : un
    /// accès sensible en dure d'autant moins.
    #[serde(default)]
    since: Duration,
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
        for list in [&mut self.current, &mut self.expired] {
            list.retain(|current| current.group != group.name || current.scope != scope);
        }
        let id = self.next_id();
        self.current.push(Current {
            id,
            group: group.name.clone(),
            scope,
            until,
            since: now,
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

    /// Un numéro qui n'a jamais servi, pour une ouverture ou un partage.
    pub fn next_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    pub fn id(&self, group: &str, scope: &Scope) -> Option<u64> {
        self.get(group, scope).map(|current| current.id)
    }

    /// Vrai si l'ouverture dure plus, depuis son début, que ne le peut un accès sensible.
    pub fn is_too_long_for_sensitive(&self, group: &str, scope: &Scope) -> bool {
        self.get(group, scope).is_some_and(|current| {
            current
                .until
                .is_none_or(|until| until > current.since + MAX_SENSITIVE)
        })
    }

    fn get(&self, group: &str, scope: &Scope) -> Option<&Current> {
        self.current
            .iter()
            .find(|current| current.group == group && current.scope == *scope)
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
        let is_left = self
            .for_group(group)
            .any(|scope| closed.overlaps(&Extent::new(scope, catalog)));
        if is_left {
            return Err(Refusal::WiderOpening);
        }
        if scope.permission.is_none() {
            self.shares.close_with(group, scope.member.as_deref())?;
        }
        Ok(())
    }

    /// Un groupe de NixOS qui a le même nom ne doit pas hériter de ces ouvertures.
    pub fn forget(&mut self, group: &str) {
        self.current.retain(|current| current.group != group);
        self.expired.retain(|current| current.group != group);
        self.shares.forget(group);
    }

    /// Les groupes permanents fermés le restent. Les partages aussi restent, sans que
    /// personne ne les joigne : leur serveur tourne encore.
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
        self.shares.rename(group, new_name);
    }

    /// Met à part ce qui a expiré, et oublie ce dont le groupe, le membre ou
    /// l'autorisation n'existe plus : les recréer ne doit rien rouvrir.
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
        self.shares.prune(groups, now);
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
                current.given = Some(MAX_SENSITIVE);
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
        // Celles d'un groupe limité du même nom.
        if !self.is_restricted_now(group) {
            return Vec::new();
        }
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
                    id: current.id,
                    scope: current.scope.clone(),
                    seconds_left,
                    seconds_given: current.given.map(|given| given.as_secs()),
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

/// Vrai pour un groupe limité que NixOS déclare aussi, par exemple après un export.
pub fn is_declared_twice(groups: &[Group], group: &Group) -> bool {
    let mut others = groups.iter().filter(|other| other.name == group.name);
    !group.permanent && others.any(|other| other.permanent)
}
