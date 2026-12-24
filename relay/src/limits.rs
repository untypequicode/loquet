//! Des seaux à jetons : au-delà d'un rythme, on n'écoute plus.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    time::{Duration, Instant},
};

/// Combien d'un coup, et en combien de temps un jeton revient.
#[derive(Clone, Copy)]
pub struct Rate {
    pub burst: u32,
    pub every: Duration,
}

pub struct Bucket {
    /// Quand le seau sera plein. Dans le passé, il l'est.
    full_at: Instant,
}

impl Bucket {
    pub fn new(now: Instant) -> Self {
        Self { full_at: now }
    }

    pub fn take(&mut self, rate: Rate, now: Instant) -> bool {
        let next = self.full_at.max(now) + rate.every;
        let allowed = next <= now + rate.every * rate.burst;
        if allowed {
            self.full_at = next;
        }
        allowed
    }
}

/// Les poignées de main qu'une même adresse peut faire calculer au relais.
const PER_SOURCE: Rate = Rate {
    burst: 20,
    every: Duration::from_millis(200),
};

const MAX_SOURCES: usize = 4096;

/// Un seau par adresse, ou par réseau /64 en IPv6 : un seul abonné en a autant qu'il veut.
#[derive(Default)]
pub struct Sources(HashMap<IpAddr, Bucket>);

impl Sources {
    pub fn take(&mut self, address: IpAddr, now: Instant) -> bool {
        let source = match address {
            IpAddr::V6(address) => {
                IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() & !(u128::MAX >> 64)))
            }
            address => address,
        };
        if self.0.len() >= MAX_SOURCES && !self.0.contains_key(&source) {
            self.forget_full(now);
            if self.0.len() >= MAX_SOURCES {
                return false;
            }
        }
        let bucket = self.0.entry(source).or_insert_with(|| Bucket::new(now));
        bucket.take(PER_SOURCE, now)
    }

    /// Un seau plein ne dit rien de plus que son absence.
    pub fn forget_full(&mut self, now: Instant) {
        self.0.retain(|_, bucket| bucket.full_at > now);
    }
}
