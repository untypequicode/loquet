//! Qui a le droit de se servir du relais, et avec qui. Une demande change cet état, ou dit
//! pourquoi elle est refusée.

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    net::Ipv4Addr,
};

use loquet_control::{
    Answer, Arrival, Key, MAX_LIFETIME, REPLY_LIFETIME, Refusal, Registered, Request, Sealed,
    Ticket,
};
use serde::{Deserialize, Serialize};

use crate::admin;

/// De quoi tenir dans la mémoire annoncée.
const MAX_KEYS: usize = 500;
const MAX_FRIENDS: usize = 100;
const MAX_INVITATIONS: usize = 500;
/// Celles d'un même PC qui attendent encore quelqu'un.
const MAX_OPEN: usize = 20;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// Le début des adresses que donne le relais, un réseau /16.
    network: Option<Ipv4Addr>,
    keys: BTreeMap<Key, Registered>,
    /// Les seules paires de clés qui se voient, chacune dans l'ordre. Il n'y a pas de groupes
    /// ici.
    pairs: BTreeSet<(Key, Key)>,
    invitations: BTreeMap<Ticket, Kept>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Kept {
    /// Absent si elle vient du relais lui-même.
    inviter: Option<Key>,
    /// L'adresse réservée à une clé encore inconnue.
    address: Option<Ipv4Addr>,
    /// En secondes depuis 1970.
    expires: u64,
    /// Celui qui a répondu : l'invitation n'est plus qu'à lui.
    guest: Option<Guest>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Guest {
    key: Key,
    /// Ce qui reste à montrer à l'invitant.
    request: Option<Sealed>,
    accepted: bool,
    reply: Option<Sealed>,
}

impl State {
    /// Choisit le réseau au premier démarrage, puis n'en change plus : les PC ont gardé leur
    /// adresse. `wanted` : celui que demande l'administrateur.
    pub fn choose_network(&mut self, wanted: Option<Ipv4Addr>) -> Result<(), &'static str> {
        match (self.network, wanted) {
            (Some(known), Some(wanted)) if known != wanted && !self.is_empty() => {
                Err("LOQUET_RELAY_NETWORK cannot change once PCs have joined")
            }
            (Some(_), None) => Ok(()),
            (_, Some(wanted)) => {
                self.network = Some(wanted);
                Ok(())
            }
            (None, None) => {
                // Ceux que prennent souvent une box, un VPN ou un outil de conteneurs.
                const COMMON: [u8; 12] = [0, 1, 2, 8, 10, 20, 42, 88, 96, 100, 244, 255];
                let second = random_among(256, |n| !COMMON.contains(&(n as u8)));
                let second = second.ok_or("no random numbers")?;
                self.network = Some(Ipv4Addr::new(10, second as u8, 0, 0));
                Ok(())
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.keys.values().all(|known| known.address.is_none()) && self.invitations.is_empty()
    }

    fn address(&self, number: u16) -> Ipv4Addr {
        let network = self.network.unwrap_or(Ipv4Addr::UNSPECIFIED);
        Ipv4Addr::from_bits(network.to_bits() | u32::from(number))
    }

    /// L'adresse du relais dans ses sessions.
    pub fn control(&self) -> Ipv4Addr {
        self.address(1)
    }

    pub fn keys(&self) -> impl Iterator<Item = (&Key, &Registered)> {
        self.keys.iter()
    }

    /// Les clés que le relais écoute : celles qu'il connaît, et celles qui attendent la
    /// réponse d'un invitant.
    pub fn heard_keys(&self) -> Vec<Key> {
        let guests = self.invitations.values().filter_map(|i| i.guest.as_ref());
        let guests = guests.map(|guest| guest.key);
        let guests = guests.filter(|guest| !self.keys.contains_key(guest));
        self.keys.keys().copied().chain(guests).collect()
    }

    pub fn pairs(&self) -> Vec<(Key, Key)> {
        self.pairs.iter().copied().collect()
    }

    pub fn friends<'a>(&'a self, key: &'a Key) -> impl Iterator<Item = Key> + 'a {
        self.pairs.iter().filter_map(move |(a, b)| match key {
            key if key == a => Some(*b),
            key if key == b => Some(*a),
            _ => None,
        })
    }

    pub fn open_invitations(&self) -> usize {
        let invitations = self.invitations.values();
        invitations.filter(|kept| !kept.is_accepted()).count()
    }

    /// À la main, par l'administrateur.
    pub fn allow(&mut self, a: Key, b: Key) -> Result<(), admin::Refusal> {
        if a == b {
            return Err(admin::Refusal::SameKey);
        }
        for key in [a, b] {
            let unknown = Registered {
                address: None,
                admin: false,
            };
            self.keys.entry(key).or_insert(unknown);
        }
        if self.pair(a, b) {
            Ok(())
        } else {
            Err(admin::Refusal::Full)
        }
    }

    /// Faux s'il y en a trop. L'état est alors à jeter.
    fn pair(&mut self, a: Key, b: Key) -> bool {
        self.pairs.insert((a.min(b), a.max(b)));
        self.keys.len() <= MAX_KEYS
            && [a, b]
                .iter()
                .all(|key| self.friends(key).count() <= MAX_FRIENDS)
    }

    /// Oublie une clé, ses paires et ses invitations.
    pub fn remove(&mut self, key: &Key) -> Result<(), admin::Refusal> {
        if self.keys.remove(key).is_none() {
            return Err(admin::Refusal::UnknownKey);
        }
        self.pairs.retain(|(a, b)| a != key && b != key);
        self.invitations
            .retain(|_, kept| kept.inviter != Some(*key) && !kept.is_for(key));
        self.forget_alone();
        Ok(())
    }

    pub fn separate(&mut self, a: Key, b: Key) -> Result<(), admin::Refusal> {
        if !self.pairs.remove(&(a.min(b), a.max(b))) {
            return Err(admin::Refusal::UnknownPair);
        }
        // Sa réponse ne vaut plus rien, s'il ne l'a pas encore lue.
        self.invitations.retain(|_, kept| {
            let between = |inviter: Key, guest: &Key| {
                kept.inviter == Some(inviter) && kept.is_accepted() && kept.is_for(guest)
            };
            !between(a, &b) && !between(b, &a)
        });
        self.forget_alone();
        Ok(())
    }

    /// Une clé sans aucune paire ne sert à rien, sauf à celui qui peut en inviter d'autres.
    fn forget_alone(&mut self) {
        let pairs = &self.pairs;
        self.keys
            .retain(|key, known| known.admin || pairs.iter().any(|(a, b)| a == key || b == key));
        let keys = &self.keys;
        self.invitations.retain(|_, kept| {
            kept.inviter
                .is_none_or(|inviter| keys.contains_key(&inviter))
        });
    }

    /// Vrai si une invitation est arrivée à son terme.
    pub fn expire(&mut self, now: u64) -> bool {
        let before = self.invitations.len();
        self.invitations.retain(|_, kept| kept.expires > now);
        self.invitations.len() < before
    }

    /// `inviter` : absent pour une invitation du relais, dont l'invité peut en inviter
    /// d'autres.
    pub fn invite(
        &mut self,
        ticket: Ticket,
        inviter: Option<Key>,
        seconds: u32,
        now: u64,
    ) -> Result<Option<Ipv4Addr>, Refusal> {
        if let Some(kept) = self.invitations.get(&ticket) {
            return match kept.inviter == inviter {
                true => Ok(kept.address),
                false => Err(Refusal::UnknownInvitation),
            };
        }
        let is_admin = match inviter {
            Some(inviter) => {
                let known = self.keys.get(&inviter);
                known.ok_or(Refusal::NotRegistered)?.admin
            }
            None => true,
        };
        let kept = self.invitations.values();
        let open = kept.filter(|kept| kept.inviter == inviter && !kept.is_accepted());
        if open.count() >= MAX_OPEN || self.invitations.len() >= MAX_INVITATIONS {
            return Err(Refusal::Full);
        }
        let address = match is_admin {
            true => Some(self.free_address().ok_or(Refusal::Full)?),
            false => None,
        };
        let kept = Kept {
            inviter,
            address,
            expires: now + u64::from(seconds.clamp(1, MAX_LIFETIME)),
            guest: None,
        };
        self.invitations.insert(ticket, kept);
        Ok(address)
    }

    /// Au hasard : l'adresse d'un PC parti ne doit pas aller tout de suite à un autre.
    fn free_address(&self) -> Option<Ipv4Addr> {
        let known = self.keys.values().filter_map(|known| known.address);
        let reserved = self.invitations.values().filter_map(|kept| kept.address);
        let taken: BTreeSet<Ipv4Addr> = known.chain(reserved).collect();
        let number = random_among(u16::MAX, |number| {
            number > 1 && !taken.contains(&self.address(number))
        });
        number.map(|number| self.address(number))
    }

    /// Répond au PC qui a la clé `from`.
    pub fn answer(&mut self, from: Key, request: Request, now: u64) -> Answer {
        self.expire(now);
        match request {
            Request::Hello => Answer::Hello(self.keys.get(&from).copied()),
            Request::Invite { ticket, seconds } => {
                match self.invite(ticket, Some(from), seconds, now) {
                    Ok(address) => Answer::Invited { address },
                    Err(refusal) => Answer::Refused(refusal),
                }
            }
            Request::Cancel { ticket } | Request::Reject { ticket } => {
                if let Some(kept) = self.invitations.get(&ticket)
                    && kept.inviter == Some(from)
                    && !kept.is_accepted()
                {
                    self.invitations.remove(&ticket);
                }
                Answer::Done
            }
            Request::Next => {
                let mut kept = self.invitations.iter();
                Answer::Next(kept.find_map(|(ticket, kept)| {
                    let guest = kept.guest.as_ref()?;
                    (kept.inviter == Some(from)).then_some(Arrival {
                        ticket: *ticket,
                        key: guest.key,
                        registered: self.keys.get(&guest.key).and_then(|known| known.address),
                        request: guest.request.clone()?,
                    })
                }))
            }
            Request::Accept { ticket, key, reply } => {
                match self.accept(from, ticket, key, Some(reply), now) {
                    Ok(()) => Answer::Done,
                    Err(refusal) => Answer::Refused(refusal),
                }
            }
            Request::Join { ticket, request } => {
                let joined = self.join(from, ticket, request);
                joined.unwrap_or_else(Answer::Refused)
            }
            Request::Register { ticket, key } => match self.register(from, ticket, key, now) {
                Ok(()) => Answer::Done,
                Err(refusal) => Answer::Refused(refusal),
            },
            Request::Separate { key } => {
                // Déjà fait, ou jamais permis : c'est ce qui est demandé.
                _ = self.separate(from, key);
                Answer::Done
            }
        }
    }

    fn accept(
        &mut self,
        from: Key,
        ticket: Ticket,
        key: Key,
        reply: Option<Sealed>,
        now: u64,
    ) -> Result<(), Refusal> {
        let mut changed = self.clone();
        let can_register = self.keys.get(&from).is_some_and(|known| known.admin);
        let kept = changed.invitations.get_mut(&ticket);
        let kept = kept.filter(|kept| kept.inviter == Some(from));
        let kept = kept.ok_or(Refusal::UnknownInvitation)?;
        let guest = kept.guest.as_mut().filter(|guest| guest.key == key);
        let guest = guest.ok_or(Refusal::UnknownInvitation)?;
        if guest.accepted {
            return Ok(());
        }
        guest.accepted = true;
        guest.request = None;
        guest.reply = reply;
        kept.expires = now + u64::from(REPLY_LIFETIME);
        let address = kept.address.take();
        if let Entry::Vacant(unknown) = changed.keys.entry(key) {
            let address = address.filter(|_| can_register);
            unknown.insert(Registered {
                address: Some(address.ok_or(Refusal::NotAllowed)?),
                admin: false,
            });
        }
        if !changed.pair(from, key) {
            return Err(Refusal::Full);
        }
        *self = changed;
        Ok(())
    }

    /// Une clé que l'invitant tient déjà. Jamais celle d'un autre PC : lui n'a rien demandé.
    fn register(&mut self, from: Key, ticket: Ticket, key: Key, now: u64) -> Result<(), Refusal> {
        let kept = self.invitations.get_mut(&ticket);
        let kept = kept.filter(|kept| kept.inviter == Some(from));
        let kept = kept.ok_or(Refusal::UnknownInvitation)?;
        if kept.guest.is_some() {
            // Déjà fait, ou quelqu'un a répondu avant.
            return match kept.is_for(&key) && kept.is_accepted() {
                true => Ok(()),
                false => Err(Refusal::UnknownInvitation),
            };
        }
        if self.keys.contains_key(&key) {
            return Err(Refusal::NotAllowed);
        }
        kept.guest = Some(Guest {
            key,
            request: None,
            accepted: false,
            reply: None,
        });
        let accepted = self.accept(from, ticket, key, None, now);
        if accepted.is_err()
            && let Some(kept) = self.invitations.get_mut(&ticket)
        {
            kept.guest = None;
        }
        accepted
    }

    fn join(
        &mut self,
        from: Key,
        ticket: Ticket,
        request: Option<Sealed>,
    ) -> Result<Answer, Refusal> {
        let known = self.keys.get(&from).copied();
        let is_full = self.keys.len() >= MAX_KEYS;
        let kept = self.invitations.get_mut(&ticket);
        let kept = kept.ok_or(Refusal::UnknownInvitation)?;
        let is_taken = kept.guest.is_some() && !kept.is_for(&from);
        if is_taken || kept.inviter == Some(from) {
            return Err(Refusal::UnknownInvitation);
        }
        if known.is_none() && kept.address.is_none() {
            return Err(Refusal::NotAllowed);
        }
        if known.is_none() && is_full {
            return Err(Refusal::Full);
        }
        if kept.inviter.is_none() {
            let registered = Registered {
                address: match known {
                    Some(known) if known.address.is_some() => known.address,
                    _ => kept.address,
                },
                admin: true,
            };
            kept.guest = Some(Guest {
                key: from,
                request: None,
                accepted: true,
                reply: None,
            });
            self.keys.insert(from, registered);
            return Ok(Answer::Joined {
                registered,
                reply: None,
            });
        }
        let guest = match &mut kept.guest {
            Some(guest) => guest,
            guest => guest.insert(Guest {
                key: from,
                request: Some(request.ok_or(Refusal::UnknownInvitation)?),
                accepted: false,
                reply: None,
            }),
        };
        Ok(match (known, guest.accepted) {
            (Some(registered), true) => Answer::Joined {
                registered,
                reply: guest.reply.clone(),
            },
            _ => Answer::Waiting,
        })
    }
}

impl Kept {
    fn is_accepted(&self) -> bool {
        self.guest.as_ref().is_some_and(|guest| guest.accepted)
    }

    fn is_for(&self, key: &Key) -> bool {
        self.guest.as_ref().is_some_and(|guest| guest.key == *key)
    }
}

/// Un nombre au hasard sous `limit`, qui convient. Rien après beaucoup d'essais.
fn random_among(limit: u16, suits: impl Fn(u16) -> bool) -> Option<u16> {
    let mut tries = (0..1000).filter_map(|_| {
        let mut bytes = [0; 2];
        getrandom::getrandom(&mut bytes).ok()?;
        Some(u16::from_be_bytes(bytes) % limit)
    });
    tries.find(|number| suits(*number))
}
