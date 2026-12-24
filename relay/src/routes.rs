//! À qui va un paquet : chaque PC choisit un index au hasard pendant la poignée de main, et
//! l'autre l'écrit en clair sur tout ce qu'il lui envoie ensuite.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use crate::limits::{Bucket, Rate};

/// Le numéro d'une clé, jamais réutilisé tant que le relais tourne.
pub type Id = u32;

/// Un peu plus que la plus longue vie d'une session WireGuard (180 s).
pub const LIFETIME: Duration = Duration::from_secs(240);

/// Les index gardés pour chaque sens d'une paire. WireGuard en utilise deux ou trois.
const PER_FLOW: usize = 8;

/// Une poignée de main est refaite toutes les deux minutes, et réessayée toutes les 5 s.
const HANDSHAKES: Rate = Rate {
    burst: 10,
    every: Duration::from_secs(1),
};

#[derive(Default)]
pub struct Routes {
    by_index: HashMap<u32, Vec<Route>>,
    flows: HashMap<(Id, Id), Flow>,
}

struct Route {
    /// Celui qui écrit cet index sur ses paquets.
    from: Id,
    to: Id,
    until: Instant,
    /// Des données l'ont suivie : ce n'est pas une poignée de main restée sans suite.
    used: bool,
}

struct Flow {
    /// Du plus ancien au plus récent.
    indices: Vec<u32>,
    handshakes: Bucket,
}

/// Une route, telle qu'elle est conservée d'un démarrage à l'autre.
pub struct Known {
    pub from: Id,
    pub index: u32,
    pub to: Id,
    pub until: Instant,
}

impl Routes {
    /// Vrai si `from` peut encore proposer une poignée de main à `to`.
    pub fn may_shake(&mut self, from: Id, to: Id, now: Instant) -> bool {
        self.flow(from, to, now).handshakes.take(HANDSHAKES, now)
    }

    /// Retient que `from` écrira cet index pour joindre `to`, qui l'a choisi. Faux si
    /// l'index mène déjà ailleurs : `to` prendrait le trafic d'un autre.
    pub fn learn(&mut self, known: Known, now: Instant) -> bool {
        let Known {
            from,
            index,
            to,
            until,
        } = known;
        // Le relais reconnaît ses propres sessions avec `from` à ce début.
        if index >> 8 == from {
            return false;
        }
        let route = self.by_index.get_mut(&index);
        if let Some(route) = route.and_then(|r| r.iter_mut().find(|route| route.from == from)) {
            let is_same = route.to == to;
            if is_same {
                route.until = until;
            }
            return is_same;
        }

        let by_index = &self.by_index;
        let is_used = |index: &u32| {
            let mut routes = by_index.get(index).into_iter().flatten();
            routes.any(|route| route.from == from && route.used)
        };
        let flow = self.flows.entry((from, to)).or_insert_with(|| Flow {
            indices: Vec::new(),
            handshakes: Bucket::new(now),
        });
        let evicted = (flow.indices.len() >= PER_FLOW).then(|| {
            let unused = flow.indices.iter().position(|index| !is_used(index));
            flow.indices.remove(unused.unwrap_or(0))
        });
        flow.indices.push(index);
        if let Some(evicted) = evicted {
            self.remove(evicted, |route| route.from == from);
        }
        self.by_index.entry(index).or_default().push(Route {
            from,
            to,
            until,
            used: false,
        });
        true
    }

    /// Où mène cet index, écrit par `from`.
    pub fn find(&self, from: Id, index: u32, now: Instant) -> Option<Id> {
        let mut routes = self.by_index.get(&index)?.iter();
        let route = routes.find(|route| route.from == from && route.until > now)?;
        Some(route.to)
    }

    pub fn follow(&mut self, from: Id, index: u32, now: Instant) -> Option<Id> {
        let mut routes = self.by_index.get_mut(&index)?.iter_mut();
        let route = routes.find(|route| route.from == from && route.until > now)?;
        route.used = true;
        Some(route.to)
    }

    /// Le seul qui puisse écrire cet index.
    pub fn sole_sender(&self, index: u32, now: Instant) -> Option<Id> {
        let mut routes = self.by_index.get(&index)?.iter();
        let first = routes.next().filter(|route| route.until > now)?;
        routes.next().is_none().then_some(first.from)
    }

    pub fn expire(&mut self, now: Instant) {
        self.retain(|route| route.until > now);
    }

    /// Oublie ce qui va d'un PC à l'autre, dans les deux sens.
    pub fn forget_pair(&mut self, a: Id, b: Id) {
        self.retain(|route| (route.from, route.to) != (a, b) && (route.from, route.to) != (b, a));
        self.flows.remove(&(a, b));
        self.flows.remove(&(b, a));
    }

    pub fn all(&self) -> impl Iterator<Item = Known> {
        self.by_index.iter().flat_map(|(index, routes)| {
            routes.iter().map(|route| Known {
                from: route.from,
                index: *index,
                to: route.to,
                until: route.until,
            })
        })
    }

    fn flow(&mut self, from: Id, to: Id, now: Instant) -> &mut Flow {
        self.flows.entry((from, to)).or_insert_with(|| Flow {
            indices: Vec::new(),
            handshakes: Bucket::new(now),
        })
    }

    fn remove(&mut self, index: u32, is_gone: impl Fn(&Route) -> bool) {
        if let Some(routes) = self.by_index.get_mut(&index) {
            routes.retain(|route| !is_gone(route));
            if routes.is_empty() {
                self.by_index.remove(&index);
            }
        }
    }

    fn retain(&mut self, is_kept: impl Fn(&Route) -> bool) {
        let flows = &mut self.flows;
        self.by_index.retain(|index, routes| {
            routes.retain(|route| {
                let kept = is_kept(route);
                if !kept && let Some(flow) = flows.get_mut(&(route.from, route.to)) {
                    flow.indices.retain(|other| other != index);
                }
                kept
            });
            !routes.is_empty()
        });
    }
}
