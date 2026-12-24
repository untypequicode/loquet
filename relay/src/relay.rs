//! Le relais lui-même, sans réseau ni disque : un paquet entre, zéro ou plusieurs sortent.
//!
//! Chaque PC a une session WireGuard avec le relais, qui ne sert qu'à prouver où il est.
//! Les paquets qu'il échange avec un autre PC passent tels quels : le relais n'en lit que ce
//! que WireGuard laisse en clair.

use std::{
    collections::{HashMap, VecDeque},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};

use boringtun::{
    noise::{Tunn, TunnResult, handshake::parse_handshake_anon, rate_limiter::RateLimiter},
    x25519::{PublicKey, StaticSecret},
};

use loquet_control::{Key, PORT};

use crate::{
    ip,
    limits::{Bucket, Rate, Sources},
    mac1::Mac1,
    packet::{INITIATION_BYTES, Packet},
    routes::{Id, Known, LIFETIME, Routes},
};

/// Le plus grand paquet UDP.
pub const MAX_PACKET: usize = 65536;

/// Un PC parle au relais au moins toutes les 25 s.
const SILENCE: Duration = Duration::from_secs(150);

/// Les poignées de main calculées sans preuve que l'adresse d'origine est la bonne.
const UNPROVEN: Rate = Rate {
    burst: 100,
    every: Duration::from_millis(20),
};

/// Pour chaque PC, à une adresse où il n'a encore rien prouvé.
const PROBES: Rate = Rate {
    burst: 2,
    every: Duration::from_secs(1),
};

/// Les demandes de chaque PC, dans sa session avec le relais.
const QUESTIONS: Rate = Rate {
    burst: 20,
    every: Duration::from_millis(200),
};

/// Les clés inconnues avec qui le relais ouvre une session : l'une d'elles a peut-être une
/// invitation. Elle a ce temps pour le dire.
const MAX_GUESTS: usize = 32;
const GUEST_TIME: Duration = Duration::from_secs(60);

/// Avant ce temps, un inconnu ne peut pas prendre la place d'un autre.
const GUEST_MIN_TIME: Duration = Duration::from_secs(5);
/// De même quand rien ne prouve que le paquet vient de ce PC. À part : un ami bavard ne doit pas
/// épuiser les demandes que le PC déclenche lui-même.
const GUESSES: Rate = Rate {
    burst: 1,
    every: Duration::from_secs(5),
};

/// `boringtun` ne garde que 24 bits du numéro d'un PC.
const LAST_ID: Id = (1 << 24) - 1;

/// Après la première, à 5 s d'écart.
const PROBE_RETRIES: u8 = 3;

/// Les adresses dont on attend une preuve, et les inconnus dont on compte les octets.
const MAX_WAITING: usize = 1024;
const WAITING_TIME: Duration = Duration::from_secs(10);

pub struct Relay {
    private: StaticSecret,
    public: PublicKey,
    mac1: Mac1,
    /// Exige toujours une preuve de l'adresse d'origine (le « cookie » de WireGuard).
    cookies: RateLimiter,
    /// Celui qu'exige `boringtun`, sans effet : les limites de ce fichier ne laissent pas un
    /// inconnu épuiser celle d'un PC.
    no_limit: Arc<RateLimiter>,
    unproven: Bucket,
    sources: Sources,
    proven_sources: Sources,
    peers: HashMap<Id, Peer>,
    ids: HashMap<Key, Id>,
    next_id: Id,
    /// Seulement des adresses prouvées.
    located: HashMap<SocketAddr, Id>,
    waiting: HashMap<SocketAddr, Waiting>,
    routes: Routes,
    /// L'adresse du relais dans ses sessions avec les PC.
    control: SocketAddrV4,
    questions: Vec<Question>,
    /// Une adresse ou une route a changé depuis [`Self::take_changed`].
    changed: bool,
    buffer: Box<[u8]>,
}

/// Un message d'un PC au relais, dans leur session : seul ce PC a pu l'écrire.
pub struct Question {
    pub from: Key,
    address: SocketAddrV4,
    pub message: Vec<u8>,
}

struct Peer {
    key: Key,
    /// Jusqu'à quand garder cette clé, si le relais ne la connaît pas.
    guest_until: Option<Instant>,
    tunnel: Tunn,
    friends: Vec<Friend>,
    /// Là où il est, s'il a parlé récemment.
    address: Option<SocketAddr>,
    /// Là où il a répondu en dernier, à conserver d'un démarrage à l'autre.
    last_address: Option<SocketAddr>,
    heard_at: Option<Instant>,
    /// Les messages de poignée de main qu'on lui a envoyés, et où. Seul celui qui les reçoit
    /// là peut continuer la session.
    offered: VecDeque<(u32, SocketAddr)>,
    probes: Bucket,
    questions: Bucket,
    guesses: Bucket,
    /// Où réessayer, et combien de fois.
    probed: Option<(SocketAddr, u8)>,
}

struct Friend {
    id: Id,
    mac1: Mac1,
}

struct Waiting {
    until: Instant,
    /// Les octets reçus d'un inconnu, à ne pas dépasser en réponse.
    received: usize,
    /// Une poignée de main vers un autre PC, arrivée avant la preuve.
    held: Option<Vec<u8>>,
}

/// Ce que montre `loquet-relay show`.
pub struct Presence {
    pub address: SocketAddr,
    pub heard: Duration,
}

/// Ce qui permet de reprendre vite après un redémarrage.
pub struct Memory {
    pub addresses: Vec<(Key, SocketAddr)>,
    /// Qui écrit cet index, pour joindre qui, et encore combien de temps.
    pub routes: Vec<(Key, u32, Key, Duration)>,
}

pub trait Send: FnMut(SocketAddr, &[u8]) {}
impl<T: FnMut(SocketAddr, &[u8])> Send for T {}

impl Relay {
    /// `control` : l'adresse du relais dans ses sessions avec les PC.
    pub fn new(private: [u8; 32], control: Ipv4Addr, now: Instant) -> Self {
        let private = StaticSecret::from(private);
        let public = PublicKey::from(&private);
        Self {
            mac1: Mac1::of(&Key(public.to_bytes())),
            cookies: RateLimiter::new(&public, 0),
            no_limit: Arc::new(RateLimiter::new(&public, u64::MAX)),
            private,
            public,
            unproven: Bucket::new(now),
            sources: Sources::default(),
            proven_sources: Sources::default(),
            peers: HashMap::new(),
            ids: HashMap::new(),
            next_id: 1,
            located: HashMap::new(),
            waiting: HashMap::new(),
            routes: Routes::default(),
            control: SocketAddrV4::new(control, PORT),
            questions: Vec::new(),
            changed: false,
            buffer: vec![0; MAX_PACKET].into(),
        }
    }

    pub fn public_key(&self) -> Key {
        Key(self.public.to_bytes())
    }

    /// Les seules clés et les seules paires permises. Le reste est oublié tout de suite, sauf
    /// les inconnus qui ont encore un moment pour montrer une invitation.
    pub fn allow(&mut self, keys: &[Key], pairs: &[(Key, Key)], now: Instant) {
        let known = self
            .peers
            .values()
            .filter(|peer| peer.guest_until.is_none());
        let gone: Vec<Key> = known.map(|peer| peer.key).collect();
        for key in gone.into_iter().filter(|key| !keys.contains(key)) {
            self.forget(&key);
        }
        for key in keys {
            match self.ids.get(key).and_then(|id| self.peers.get_mut(id)) {
                Some(peer) => peer.guest_until = None,
                None => _ = self.add(*key, None, now),
            }
        }
        let mut wanted: HashMap<Id, Vec<Id>> = HashMap::new();
        for (a, b) in pairs {
            if let (Some(a), Some(b)) = (self.ids.get(a), self.ids.get(b))
                && a != b
            {
                wanted.entry(*a).or_default().push(*b);
                wanted.entry(*b).or_default().push(*a);
            }
        }
        let keys: HashMap<Id, Key> = self.ids.iter().map(|(key, id)| (*id, *key)).collect();
        for (id, peer) in &mut self.peers {
            let wanted = wanted.remove(id).unwrap_or_default();
            peer.friends.retain(|friend| {
                let kept = wanted.contains(&friend.id);
                if !kept {
                    self.routes.forget_pair(*id, friend.id);
                    self.changed = true;
                }
                kept
            });
            for friend in wanted {
                if !peer.friends.iter().any(|known| known.id == friend) {
                    peer.friends.push(Friend {
                        id: friend,
                        mac1: Mac1::of(&keys[&friend]),
                    });
                }
            }
        }
    }

    fn add(&mut self, key: Key, guest_until: Option<Instant>, now: Instant) -> Id {
        // Il y a bien moins de PC que de numéros.
        while self.next_id > LAST_ID || self.peers.contains_key(&self.next_id) {
            self.next_id = if self.next_id < LAST_ID {
                self.next_id + 1
            } else {
                1
            };
        }
        let id = self.next_id;
        self.next_id += 1;
        let tunnel = Tunn::new(
            self.private.clone(),
            PublicKey::from(key.0),
            None,
            None,
            id,
            Some(Arc::clone(&self.no_limit)),
        );
        let peer = Peer {
            key,
            guest_until,
            tunnel,
            friends: Vec::new(),
            address: None,
            last_address: None,
            heard_at: None,
            offered: VecDeque::new(),
            probes: Bucket::new(now),
            questions: Bucket::new(now),
            guesses: Bucket::new(now),
            probed: None,
        };
        self.peers.insert(id, peer);
        self.ids.insert(key, id);
        id
    }

    /// Une place pour une clé inconnue. Rien s'il n'y en a plus.
    fn welcome(&mut self, key: Key, now: Instant) -> Option<Id> {
        let guests = self.peers.values().filter_map(|peer| {
            let until = peer.guest_until?;
            Some((until, peer.key))
        });
        let mut guests: Vec<(Instant, Key)> = guests.collect();
        if guests.len() >= MAX_GUESTS {
            guests.sort();
            let (until, oldest) = guests[0];
            if until > now + GUEST_TIME - GUEST_MIN_TIME {
                return None;
            }
            self.forget(&oldest);
        }
        Some(self.add(key, Some(now + GUEST_TIME), now))
    }

    pub fn take_questions(&mut self) -> Vec<Question> {
        std::mem::take(&mut self.questions)
    }

    /// Répond dans la session du PC, là où il est maintenant.
    pub fn answer(&mut self, question: &Question, message: &[u8], send: &mut impl Send) {
        let Some(peer) = self
            .ids
            .get(&question.from)
            .and_then(|id| self.peers.get_mut(id))
        else {
            return;
        };
        if let Some(address) = peer.address
            && let Some(packet) = ip::write(self.control, question.address, message)
            && let TunnResult::WriteToNetwork(packet) =
                peer.tunnel.encapsulate(&packet, &mut self.buffer)
        {
            send(address, packet);
        }
    }

    fn forget(&mut self, key: &Key) {
        let Some(id) = self.ids.remove(key) else {
            return;
        };
        if let Some(peer) = self.peers.remove(&id) {
            for friend in peer.friends {
                self.routes.forget_pair(id, friend.id);
            }
        }
        self.located.retain(|_, located| *located != id);
        self.changed = true;
    }

    /// Reprend où en était le relais avant son arrêt. Une adresse a pu changer de mains :
    /// chacune doit être prouvée à nouveau.
    pub fn restore(&mut self, memory: &Memory, now: Instant, send: &mut impl Send) {
        for (from, index, to, left) in &memory.routes {
            if let (Some(from), Some(to)) = (self.ids.get(from), self.ids.get(to))
                && self.peers[from].friends.iter().any(|f| f.id == *to)
            {
                let known = Known {
                    from: *from,
                    index: *index,
                    to: *to,
                    until: now + (*left).min(LIFETIME),
                };
                self.routes.learn(known, now);
            }
        }
        for (key, address) in &memory.addresses {
            if let Some(id) = self.ids.get(key).copied() {
                self.peers.get_mut(&id).expect("just found").last_address = Some(*address);
                self.probe(id, *address, now, send);
            }
        }
    }

    pub fn memory(&self, now: Instant) -> Memory {
        let peers = self
            .peers
            .values()
            .filter(|peer| peer.guest_until.is_none());
        let key = |id: &Id| self.peers.get(id).map(|peer| peer.key);
        Memory {
            addresses: peers
                .filter_map(|p| Some((p.key, p.last_address?)))
                .collect(),
            routes: self
                .routes
                .all()
                .filter_map(|route| {
                    let left = route.until.checked_duration_since(now)?;
                    Some((key(&route.from)?, route.index, key(&route.to)?, left))
                })
                .collect(),
        }
    }

    #[cfg(test)]
    pub fn skip_to(&mut self, id: Id) {
        self.next_id = id;
    }

    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    pub fn presence(&self, key: &Key, now: Instant) -> Option<Presence> {
        let peer = &self.peers[self.ids.get(key)?];
        Some(Presence {
            address: peer.address?,
            heard: now.saturating_duration_since(peer.heard_at?),
        })
    }

    pub fn receive(&mut self, from: SocketAddr, bytes: &[u8], now: Instant, send: &mut impl Send) {
        let Some(packet) = Packet::parse(bytes) else {
            return;
        };
        let sender = self.located.get(&from).copied();
        match packet {
            Packet::Initiation { sender: index } => {
                if self.mac1.matches(bytes) {
                    self.greet(from, bytes, now, send);
                } else if let Some(sender) = sender {
                    self.introduce(sender, index, bytes, now, send);
                } else if let Some(waiting) = self.waiting.get_mut(&from) {
                    // Sans cela, la prochaine tentative ne viendrait que 5 s plus tard.
                    waiting.held = Some(bytes.to_vec());
                }
            }
            Packet::Response {
                sender: index,
                receiver,
            } => {
                let to = sender.and_then(|sender| {
                    let to = self.routes.find(sender, receiver, now)?;
                    let mut friends = self.peers[&sender].friends.iter();
                    let is_for_them = friends.any(|f| f.id == to && f.mac1.matches(bytes));
                    is_for_them.then_some((sender, to))
                });
                let Some((sender, to)) = to else {
                    return self.own_session(from, packet, receiver, bytes, now, send);
                };
                let route = Known {
                    from: to,
                    index,
                    to: sender,
                    until: now + LIFETIME,
                };
                if self.routes.learn(route, now) {
                    self.changed = true;
                    self.forward(to, bytes, send);
                }
            }
            Packet::Cookie { receiver } | Packet::Data { receiver } => {
                if let Some(to) = sender.and_then(|id| self.routes.follow(id, receiver, now)) {
                    self.forward(to, bytes, send);
                } else if self.peers.contains_key(&(receiver >> 8)) {
                    self.own_session(from, packet, receiver, bytes, now, send);
                } else if sender.is_none() && matches!(packet, Packet::Data { .. }) {
                    self.recognize(from, receiver, bytes.len(), now, send);
                }
            }
        }
    }

    /// À appeler chaque seconde.
    pub fn tick(&mut self, now: Instant, send: &mut impl Send) {
        self.sources.forget_full(now);
        self.proven_sources.forget_full(now);
        self.waiting.retain(|_, waiting| waiting.until > now);
        self.routes.expire(now);

        let ids: Vec<Id> = self.peers.keys().copied().collect();
        for id in ids {
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            if peer.guest_until.is_some_and(|until| until < now) {
                let key = peer.key;
                self.forget(&key);
                continue;
            }
            if peer.heard_at.is_some_and(|heard| heard + SILENCE < now) {
                peer.heard_at = None;
                if let Some(address) = peer.address.take() {
                    self.located.remove(&address);
                }
                self.changed = true;
            }
            let TunnResult::WriteToNetwork(message) = peer.tunnel.update_timers(&mut self.buffer)
            else {
                continue;
            };
            let length = message.len();
            match Packet::parse(message) {
                Some(Packet::Initiation { sender }) => {
                    let Some((to, left)) = peer.probed.filter(|(_, left)| *left > 0) else {
                        continue;
                    };
                    peer.probed = Some((to, left - 1));
                    self.offer(id, sender, to, now);
                    send(to, &self.buffer[..length]);
                }
                _ => {
                    if let Some(address) = peer.address {
                        send(address, &self.buffer[..length]);
                    }
                }
            }
        }
    }

    /// Une poignée de main adressée au relais, d'où qu'elle vienne.
    fn greet(&mut self, from: SocketAddr, bytes: &[u8], now: Instant, send: &mut impl Send) {
        let calm = self.sources.take(from.ip(), now) && self.unproven.take(UNPROVEN, now);
        if !calm {
            // Trop de demandes : l'adresse doit d'abord recevoir de quoi continuer. Moins
            // d'octets qu'il n'en est venu, et presque aucun calcul.
            let mut cookie = [0; 64];
            match self
                .cookies
                .verify_packet(Some(from.ip()), bytes, &mut cookie)
            {
                Ok(_) if self.proven_sources.take(from.ip(), now) => {}
                Err(TunnResult::WriteToNetwork(cookie)) => return send(from, cookie),
                _ => return,
            }
        }
        let Ok(boringtun::noise::Packet::HandshakeInit(initiation)) =
            Tunn::parse_incoming_packet(bytes)
        else {
            return;
        };
        let Ok(half) = parse_handshake_anon(&self.private, &self.public, &initiation) else {
            return;
        };
        let Some(key) = Key::from_bytes(half.peer_static_public) else {
            return;
        };
        let known = self.ids.get(&key).copied();
        let Some(id) = known.or_else(|| self.welcome(key, now)) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let answer = peer.tunnel.decapsulate(None, bytes, &mut self.buffer);
        if let TunnResult::WriteToNetwork(answer) = answer
            && let Some(Packet::Response { sender, .. }) = Packet::parse(answer)
        {
            let length = answer.len();
            self.offer(id, sender, from, now);
            send(from, &self.buffer[..length]);
        }
    }

    /// Un message d'une session entre un PC et le relais.
    fn own_session(
        &mut self,
        from: SocketAddr,
        packet: Packet,
        receiver: u32,
        bytes: &[u8],
        now: Instant,
        send: &mut impl Send,
    ) {
        let id = receiver >> 8;
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        // Avant tout calcul : une réponse ne peut venir que de là où la question est partie.
        let was_asked = peer.offered.contains(&(receiver, from));
        if !was_asked && !matches!(packet, Packet::Data { .. }) {
            return;
        }
        let is_there = was_asked || peer.address == Some(from);
        match peer.tunnel.decapsulate(None, bytes, &mut self.buffer) {
            // Une session vient de s'ouvrir : l'autre bout attend un premier message.
            TunnResult::WriteToNetwork(message) => send(from, message),
            // Le PC n'a le droit de parler qu'au relais, et seulement de là où il est.
            TunnResult::WriteToTunnelV4(packet, _) => {
                if let Some((address, message)) = ip::read(packet, self.control)
                    && is_there
                    && peer.questions.take(QUESTIONS, now)
                {
                    self.questions.push(Question {
                        from: peer.key,
                        address,
                        message: message.to_vec(),
                    });
                }
            }
            TunnResult::Done | TunnResult::WriteToTunnelV6(..) => {}
            TunnResult::Err(_) => return,
        }
        // Le seul message que le PC ne signe pas avec sa clé.
        if matches!(packet, Packet::Cookie { .. }) {
            return;
        }
        if peer.address == Some(from) {
            peer.heard_at = Some(now);
        } else if was_asked {
            self.locate(id, from, now, send);
        } else {
            // Il a changé de réseau, ou un autre rejoue ses paquets : la suite le dira.
            self.probe(id, from, now, send);
        }
    }

    /// Le PC est bien à cette adresse : il y a reçu ce qu'on lui a envoyé.
    fn locate(&mut self, id: Id, address: SocketAddr, now: Instant, send: &mut impl Send) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        peer.heard_at = Some(now);
        peer.probed = None;
        peer.last_address = Some(address);
        if let Some(old) = peer.address.replace(address) {
            self.located.remove(&old);
        }
        if let Some(other) = self
            .located
            .insert(address, id)
            .filter(|other| *other != id)
            && let Some(other) = self.peers.get_mut(&other)
        {
            other.address = None;
            other.heard_at = None;
        }
        self.changed = true;
        if let Some(held) = self.waiting.remove(&address).and_then(|w| w.held)
            && let Some(Packet::Initiation { sender }) = Packet::parse(&held)
        {
            self.introduce(id, sender, &held, now, send);
        }
    }

    /// Un message de ce PC, ou sa dernière adresse connue, permet de croire qu'il est là.
    fn probe(&mut self, id: Id, address: SocketAddr, now: Instant, send: &mut impl Send) {
        if let Some(peer) = self.peers.get_mut(&id)
            && peer.probes.take(PROBES, now)
        {
            peer.probed = Some((address, PROBE_RETRIES));
            self.ask_proof(id, address, now, send);
        }
    }

    /// Demande au PC de prouver qu'il est à cette adresse.
    fn ask_proof(&mut self, id: Id, address: SocketAddr, now: Instant, send: &mut impl Send) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let initiation = peer
            .tunnel
            .format_handshake_initiation(&mut self.buffer, true);
        if let TunnResult::WriteToNetwork(initiation) = initiation
            && let Some(Packet::Initiation { sender }) = Packet::parse(initiation)
        {
            let length = initiation.len();
            self.offer(id, sender, address, now);
            send(address, &self.buffer[..length]);
        }
    }

    fn offer(&mut self, id: Id, index: u32, address: SocketAddr, now: Instant) {
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.offered.truncate(3);
            peer.offered.push_front((index, address));
        }
        self.wait_for(address, now);
    }

    fn wait_for(&mut self, address: SocketAddr, now: Instant) -> Option<&mut Waiting> {
        if self.waiting.len() >= MAX_WAITING && !self.waiting.contains_key(&address) {
            return None;
        }
        let waiting = self.waiting.entry(address).or_insert(Waiting {
            until: now,
            received: 0,
            held: None,
        });
        waiting.until = now + WAITING_TIME;
        Some(waiting)
    }

    /// Des données d'une session connue, depuis une adresse inconnue : l'un des deux PC a
    /// peut-être changé de réseau. Le relais ne peut pas vérifier le paquet, mais il peut
    /// demander à ce PC s'il est là, sans jamais envoyer plus qu'il n'a reçu.
    fn recognize(
        &mut self,
        from: SocketAddr,
        index: u32,
        length: usize,
        now: Instant,
        send: &mut impl Send,
    ) {
        let Some(id) = self.routes.sole_sender(index, now) else {
            return;
        };
        let Some(waiting) = self.wait_for(from, now) else {
            return;
        };
        waiting.received += length;
        if waiting.received >= INITIATION_BYTES {
            waiting.received = 0;
            // Une seule fois, et sans changer où le relais réessaie.
            if let Some(peer) = self.peers.get_mut(&id)
                && peer.guesses.take(GUESSES, now)
            {
                self.ask_proof(id, from, now, send);
            }
        }
    }

    /// Une première poignée de main vers un autre PC : `mac1` dit lequel.
    fn introduce(
        &mut self,
        from: Id,
        index: u32,
        bytes: &[u8],
        now: Instant,
        send: &mut impl Send,
    ) {
        let mut friends = self.peers[&from].friends.iter();
        let Some(to) = friends.find(|f| f.mac1.matches(bytes)).map(|f| f.id) else {
            return;
        };
        let route = Known {
            from: to,
            index,
            to: from,
            until: now + LIFETIME,
        };
        if self.routes.may_shake(from, to, now) && self.routes.learn(route, now) {
            self.changed = true;
            self.forward(to, bytes, send);
        }
    }

    fn forward(&self, to: Id, bytes: &[u8], send: &mut impl Send) {
        if let Some(address) = self.peers.get(&to).and_then(|peer| peer.address) {
            send(address, bytes);
        }
    }
}
