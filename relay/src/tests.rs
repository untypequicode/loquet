//! Le relais face à de vrais messages WireGuard, sans réseau.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};

use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};

use loquet_control::Key;

use crate::{
    ip,
    packet::Packet,
    relay::{MAX_PACKET, Relay},
};

const RELAY_KEY: [u8; 32] = [7; 32];
const CONTROL: Ipv4Addr = Ipv4Addr::new(10, 91, 0, 1);

/// Un PC : une session avec le relais, et une avec chaque ami.
struct Pc {
    secret: [u8; 32],
    address: SocketAddr,
    relay: Tunn,
    friends: HashMap<Key, Tunn>,
    /// Ce qu'il a reçu de ses amis.
    received: Vec<Vec<u8>>,
}

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn public(secret: [u8; 32]) -> Key {
    Key(PublicKey::from(&StaticSecret::from(secret)).to_bytes())
}

fn tunnel(secret: [u8; 32], to: Key, index: u32) -> Tunn {
    let to = PublicKey::from(to.0);
    Tunn::new(StaticSecret::from(secret), to, None, None, index, None)
}

/// Un paquet IPv4 qui contient ce texte.
fn ip_packet(text: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(20 + text.len() as u16).to_be_bytes());
    packet.extend(text);
    packet
}

impl Pc {
    fn new(number: u8, friends: &[Key]) -> Self {
        let secret = [number; 32];
        let index = u32::from(number) << 16;
        Self {
            secret,
            address: address(&format!("192.0.2.{number}:5000")),
            relay: tunnel(secret, public(RELAY_KEY), index),
            friends: friends
                .iter()
                .zip(1..)
                .map(|(friend, i)| (*friend, tunnel(secret, *friend, index + i)))
                .collect(),
            received: Vec::new(),
        }
    }

    fn key(&self) -> Key {
        public(self.secret)
    }

    fn keepalive(&mut self) -> Vec<u8> {
        encapsulate(&mut self.relay, &[])
    }

    fn encrypt(&mut self, friend: Key, text: &[u8]) -> Vec<u8> {
        encapsulate(self.friends.get_mut(&friend).unwrap(), &ip_packet(text))
    }

    /// Comme le noyau, qui trouve la session à l'index ou à la clé, jamais à l'adresse.
    fn receive(&mut self, packet: &[u8]) -> Vec<Vec<u8>> {
        for tunnel in [&mut self.relay]
            .into_iter()
            .chain(self.friends.values_mut())
        {
            let mut answers = Vec::new();
            let mut buffer = vec![0; MAX_PACKET];
            let mut input = packet;
            let mut is_for_it = false;
            loop {
                match tunnel.decapsulate(None, input, &mut buffer) {
                    TunnResult::WriteToNetwork(answer) => answers.push(answer.to_vec()),
                    TunnResult::WriteToTunnelV4(packet, _) => {
                        self.received.push(packet[20..].to_vec());
                        return answers;
                    }
                    TunnResult::Done => is_for_it = true,
                    _ => {}
                }
                if is_for_it || answers.is_empty() {
                    break;
                }
                input = &[];
            }
            if is_for_it || !answers.is_empty() {
                return answers;
            }
        }
        Vec::new()
    }
}

fn encapsulate(tunnel: &mut Tunn, packet: &[u8]) -> Vec<u8> {
    match tunnel.encapsulate(packet, &mut vec![0; MAX_PACKET]) {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        other => panic!("{other:?}"),
    }
}

struct World {
    relay: Relay,
    now: Instant,
    pcs: Vec<Pc>,
    /// Tout ce que le relais a envoyé, et où.
    sent: Vec<(SocketAddr, Vec<u8>)>,
}

impl World {
    /// Des PC déjà joints par le relais. `pairs` : leurs places dans la liste.
    fn new(count: u8, pairs: &[(usize, usize)]) -> Self {
        let keys: Vec<Key> = (1..=count).map(|number| public([number; 32])).collect();
        let now = Instant::now();
        let mut relay = Relay::new(RELAY_KEY, CONTROL, now);
        let allowed: Vec<_> = pairs.iter().map(|(a, b)| (keys[*a], keys[*b])).collect();
        relay.allow(&keys, &allowed, now);
        let pcs = (1..=count).map(|number| {
            let mut friends = keys.clone();
            friends.remove(usize::from(number) - 1);
            Pc::new(number, &friends)
        });
        let mut world = Self {
            relay,
            now,
            pcs: pcs.collect(),
            sent: Vec::new(),
        };
        for pc in 0..world.pcs.len() {
            let hello = world.pcs[pc].keepalive();
            world.send(pc, hello);
        }
        world
    }

    fn key(&self, pc: usize) -> Key {
        self.pcs[pc].key()
    }

    /// Un paquet arrive au relais. Ce qu'il envoie pour cela, sans le remettre.
    fn arrive(&mut self, from: SocketAddr, packet: &[u8]) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut out = Vec::new();
        self.relay
            .receive(from, packet, self.now, &mut |to, bytes: &[u8]| {
                out.push((to, bytes.to_vec()));
            });
        self.sent.extend(out.clone());
        out
    }

    /// Un PC envoie, et tout ce qui s'ensuit arrive.
    fn send(&mut self, pc: usize, packet: Vec<u8>) {
        let mut queue = vec![(self.pcs[pc].address, packet)];
        while !queue.is_empty() {
            let (from, packet) = queue.remove(0);
            let out = self.arrive(from, &packet);
            self.deliver(out, &mut queue);
        }
    }

    fn deliver(&mut self, out: Vec<(SocketAddr, Vec<u8>)>, queue: &mut Vec<(SocketAddr, Vec<u8>)>) {
        for (to, packet) in out {
            if let Some(pc) = self.pcs.iter_mut().find(|pc| pc.address == to) {
                let answers = pc.receive(&packet);
                queue.extend(answers.into_iter().map(|answer| (to, answer)));
            }
        }
    }

    fn say(&mut self, from: usize, to: usize, text: &[u8]) {
        let key = self.key(to);
        let packet = self.pcs[from].encrypt(key, text);
        self.send(from, packet);
    }

    fn hears(&mut self, pc: usize, text: &[u8]) -> bool {
        let received = std::mem::take(&mut self.pcs[pc].received);
        received.iter().any(|other| other == text)
    }

    fn is_at(&self, pc: usize) -> Option<SocketAddr> {
        let presence = self.relay.presence(&self.key(pc), self.now);
        presence.map(|presence| presence.address)
    }
}

#[test]
fn two_pcs_talk_and_the_relay_changes_nothing() {
    let mut world = World::new(2, &[(0, 1)]);
    assert_eq!(world.is_at(0), Some(world.pcs[0].address));
    world.say(0, 1, b"hello");
    assert!(world.hears(1, b"hello"));
    world.say(1, 0, b"hello back");
    assert!(world.hears(0, b"hello back"));

    let key = world.key(1);
    let packet = world.pcs[0].encrypt(key, b"as is");
    let out = world.arrive(world.pcs[0].address, &packet);
    assert_eq!(out, [(world.pcs[1].address, packet)]);
}

#[test]
fn an_unallowed_pair_gets_nothing() {
    let mut world = World::new(3, &[(0, 1)]);
    world.sent.clear();
    world.say(0, 2, b"hello");
    world.say(2, 1, b"hello");
    assert!(world.sent.is_empty());
}

#[test]
fn an_unknown_key_gets_nothing() {
    let mut world = World::new(2, &[(0, 1)]);
    let mut stranger = Pc::new(9, &[world.key(0)]);
    let to_friend = stranger.encrypt(world.key(0), b"hello");
    assert!(world.arrive(stranger.address, &to_friend).is_empty());

    // Seulement une session avec le relais, le temps de montrer une invitation.
    let hello = stranger.keepalive();
    let out = world.arrive(stranger.address, &hello);
    assert_eq!(out.len(), 1);
    assert!(out[0].1.len() < hello.len());
    for answer in stranger.receive(&out[0].1) {
        world.arrive(stranger.address, &answer);
    }
    let keepalive = stranger.keepalive();
    world.arrive(stranger.address, &keepalive);
    assert_eq!(
        world
            .relay
            .presence(&stranger.key(), world.now)
            .map(|p| p.address),
        Some(stranger.address)
    );
    assert!(world.arrive(stranger.address, &to_friend).is_empty());
    world.now += Duration::from_secs(61);
    world.relay.tick(world.now, &mut |_, _: &[u8]| {});
    assert!(world.relay.presence(&stranger.key(), world.now).is_none());
}

#[test]
fn removing_a_pair_cuts_it_at_once() {
    let mut world = World::new(3, &[(0, 1), (0, 2)]);
    world.say(0, 1, b"one");
    world.say(0, 2, b"two");
    let keys: Vec<Key> = (0..3).map(|pc| world.key(pc)).collect();
    world.relay.allow(&keys, &[(keys[0], keys[2])], world.now);
    world.sent.clear();
    world.say(0, 1, b"cut");
    world.say(1, 0, b"cut");
    assert!(world.sent.is_empty());
    world.say(0, 2, b"still there");
    assert!(world.hears(2, b"still there"));

    world.relay.allow(&keys[1..], &[], world.now);
    let hello = world.pcs[0].keepalive();
    assert!(world.arrive(world.pcs[0].address, &hello).is_empty());
}

#[test]
fn forged_and_truncated_packets_are_harmless() {
    let mut world = World::new(2, &[(0, 1)]);
    world.say(0, 1, b"hello");
    let key = world.key(1);
    let (pc, stranger) = (world.pcs[0].address, address("198.51.100.9:9"));
    let mut fresh = Pc::new(1, &[key]);
    let samples = [
        fresh.keepalive(),
        fresh.encrypt(key, b"hello"),
        world.pcs[0].keepalive(),
        world.pcs[0].encrypt(key, b"hello"),
    ];
    let (mut received, mut sent) = (0, 0);
    let mut from_stranger = |world: &mut World, bytes: &[u8]| {
        let out = world.arrive(stranger, bytes);
        assert!(out.iter().all(|(to, _)| *to == stranger));
        received += bytes.len();
        sent += out.iter().map(|(_, bytes)| bytes.len()).sum::<usize>();
        assert!(sent <= received);
    };
    for sample in &samples {
        for length in 0..sample.len() {
            from_stranger(&mut world, &sample[..length]);
            world.arrive(pc, &sample[..length]);
        }
        for index in 0..sample.len() {
            let mut forged = sample.clone();
            forged[index] ^= 0x55;
            world.arrive(pc, &forged);
            from_stranger(&mut world, &forged);
        }
    }
    // Des octets au hasard, de toutes les longueurs.
    let mut random = vec![0; 2048];
    for length in 0..random.len() {
        getrandom::getrandom(&mut random).unwrap();
        random[0] = (length % 6) as u8;
        random[1..4].fill(0);
        from_stranger(&mut world, &random[..length]);
        world.arrive(pc, &random[..length]);
    }
    assert_eq!(world.is_at(0), Some(pc));
}

#[test]
fn a_replay_moves_nobody() {
    let mut world = World::new(2, &[(0, 1)]);
    world.say(0, 1, b"hello");
    let (home, elsewhere) = (world.pcs[0].address, address("198.51.100.9:9"));

    // Une première poignée de main, prise au passage.
    let hello = tunnel_initiation(&mut world, 0);
    world.arrive(home, &hello);
    assert!(world.arrive(elsewhere, &hello).is_empty());
    // Prise au passage, et arrivée avant l'originale : le relais répond à un inconnu,
    // qui ne peut rien en faire.
    let hello = tunnel_initiation(&mut world, 0);
    let out = world.arrive(elsewhere, &hello);
    assert!(
        out.iter()
            .all(|(to, bytes)| *to == elsewhere && bytes.len() < hello.len())
    );
    assert_eq!(world.is_at(0), Some(home));

    // Des données déjà passées, puis des données retenues.
    let keepalive = world.pcs[0].keepalive();
    world.arrive(home, &keepalive);
    assert!(world.arrive(elsewhere, &keepalive).is_empty());
    let keepalive = world.pcs[0].keepalive();
    let out = world.arrive(elsewhere, &keepalive);
    assert!(matches!(
        Packet::parse(&out[0].1),
        Some(Packet::Initiation { .. })
    ));
    assert_eq!(world.is_at(0), Some(home));
    world.say(1, 0, b"still home");
    assert!(world.hears(0, b"still home"));
}

/// Une nouvelle poignée de main de ce PC avec le relais.
fn tunnel_initiation(world: &mut World, pc: usize) -> Vec<u8> {
    let tunnel = &mut world.pcs[pc].relay;
    match tunnel.format_handshake_initiation(&mut vec![0; MAX_PACKET], true) {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn nothing_is_amplified() {
    let mut world = World::new(1, &[]);
    let mut cookies = 0;
    for source in 0..=255 {
        let spoofed = address(&format!("203.0.113.{source}:53"));
        for _ in 0..30 {
            let hello = tunnel_initiation(&mut world, 0);
            let out = world.arrive(spoofed, &hello);
            assert!(out.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() < hello.len());
            for (to, bytes) in out {
                assert_eq!(to, spoofed);
                cookies +=
                    usize::from(matches!(Packet::parse(&bytes), Some(Packet::Cookie { .. })));
            }
        }
    }
    // Au-delà d'un certain rythme, plus aucun calcul sans preuve.
    assert!(cookies > 7000, "{cookies}");
    assert_eq!(world.is_at(0), Some(world.pcs[0].address));
}

#[test]
fn a_flood_does_not_keep_a_pc_out() {
    let mut world = World::new(2, &[(0, 1)]);
    let pc = world.pcs[1].address;
    for _ in 0..500 {
        let hello = tunnel_initiation(&mut world, 0);
        world.arrive(pc, &hello);
    }
    // Il reçoit de quoi prouver son adresse, et recommence.
    let mut fresh = Pc::new(2, &[]);
    fresh.address = pc;
    let hello = fresh.keepalive();
    let out = world.arrive(pc, &hello);
    fresh.receive(&out[0].1);
    let again = match fresh
        .relay
        .format_handshake_initiation(&mut vec![0; MAX_PACKET], true)
    {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        other => panic!("{other:?}"),
    };
    let out = world.arrive(pc, &again);
    assert!(matches!(
        Packet::parse(&out[0].1),
        Some(Packet::Response { .. })
    ));
}

#[test]
fn forged_answers_do_not_keep_a_pc_out() {
    let mut world = World::new(2, &[(0, 1)]);
    // Un inconnu connaît la clé publique du relais, et devine le numéro du PC.
    for number in 0..100 {
        let mut forged = vec![0; 92];
        forged[0] = 2;
        forged[8..12].copy_from_slice(&((1 << 8) + number % 8_u32).to_le_bytes());
        let macs = mac1(world.relay.public_key(), &forged[..60]);
        forged[60..76].copy_from_slice(&macs);
        assert!(world.arrive(address("198.51.100.9:9"), &forged).is_empty());
    }
    let hello = tunnel_initiation(&mut world, 0);
    let out = world.arrive(world.pcs[0].address, &hello);
    assert!(matches!(
        Packet::parse(&out[0].1),
        Some(Packet::Response { .. })
    ));
}

/// Comme n'importe qui peut le calculer.
fn mac1(key: Key, message: &[u8]) -> [u8; 16] {
    use blake2::{
        Blake2s256, Blake2sMac,
        digest::{Digest as _, FixedOutput as _, KeyInit as _, Update as _, consts::U16},
    };
    let hash = Blake2s256::new_with_prefix(b"mac1----").chain_update(key.0);
    let mut mac = Blake2sMac::<U16>::new(&hash.finalize());
    mac.update(message);
    mac.finalize_fixed().into()
}

#[test]
fn a_pc_that_moves_is_found_again() {
    let mut world = World::new(2, &[(0, 1)]);
    world.say(0, 1, b"hello");
    world.now += Duration::from_secs(5);

    // Dès son premier message au relais.
    world.pcs[0].address = address("198.51.100.1:1");
    let keepalive = world.pcs[0].keepalive();
    world.send(0, keepalive);
    assert_eq!(world.is_at(0), Some(world.pcs[0].address));

    // Ou grâce à ce qu'il envoie à un ami, sans jamais lui répondre plus qu'il n'a envoyé.
    world.now += Duration::from_secs(5);
    world.pcs[0].address = address("198.51.100.2:2");
    world.sent.clear();
    world.say(0, 1, &[1; 32]);
    assert!(world.sent.is_empty());
    world.say(0, 1, &[2; 100]);
    assert_eq!(world.is_at(0), Some(world.pcs[0].address));
    world.say(1, 0, b"found");
    assert!(world.hears(0, b"found"));
}

#[test]
fn after_a_restart_everything_goes_on() {
    let mut world = World::new(2, &[(0, 1)]);
    world.say(0, 1, b"hello");
    let memory = world.relay.memory(world.now);
    assert_eq!(memory.addresses.len(), 2);

    let keys = [world.key(0), world.key(1)];
    let mut relay = Relay::new(RELAY_KEY, CONTROL, world.now);
    relay.allow(&keys, &[(keys[0], keys[1])], world.now);
    let mut out = Vec::new();
    relay.restore(&memory, world.now, &mut |to, bytes: &[u8]| {
        out.push((to, bytes.to_vec()));
    });
    world.relay = relay;
    assert_eq!(world.is_at(0), None);
    let mut queue = Vec::new();
    world.deliver(out, &mut queue);
    for (from, packet) in queue {
        world.arrive(from, &packet);
    }
    assert_eq!(world.is_at(0), Some(world.pcs[0].address));
    // Sans nouvelle poignée de main entre les deux PC.
    world.say(0, 1, b"goes on");
    assert!(world.hears(1, b"goes on"));
}

#[test]
fn a_friend_cannot_take_the_traffic_of_another() {
    let mut world = World::new(3, &[(0, 1), (0, 2)]);
    world.say(0, 1, b"hello");
    let key = world.key(1);
    let packet = world.pcs[0].encrypt(key, b"for one");
    let Some(Packet::Data { receiver }) = Packet::parse(&packet) else {
        panic!("not data");
    };
    // Le troisième annonce le même index que le deuxième, puis celui du relais.
    for index in [receiver, 1 << 8] {
        let key = world.key(0);
        let mut hello = world.pcs[2].encrypt(key, b"hello");
        hello[4..8].copy_from_slice(&index.to_le_bytes());
        let macs = mac1(key, &hello[..116]);
        hello[116..132].copy_from_slice(&macs);
        assert!(world.arrive(world.pcs[2].address, &hello).is_empty());
        world.pcs[2].friends.insert(key, tunnel([3; 32], key, 0x99));
    }
    world.send(0, packet);
    assert!(world.hears(1, b"for one"));
}

#[test]
fn a_silent_pc_is_forgotten() {
    let mut world = World::new(2, &[(0, 1)]);
    world.now += Duration::from_secs(200);
    world.relay.tick(world.now, &mut |_, _: &[u8]| {});
    assert_eq!(world.is_at(0), None);
    // Mais pas là où il était, pour le prochain démarrage.
    assert_eq!(world.relay.memory(world.now).addresses.len(), 2);
}

#[test]
fn strangers_only_share_a_few_places() {
    let mut world = World::new(2, &[(0, 1)]);
    let mut answered = 0;
    for number in 10..100 {
        let mut stranger = Pc::new(number, &[]);
        let hello = stranger.keepalive();
        answered += world.arrive(stranger.address, &hello).len();
    }
    assert_eq!(answered, 32);
    world.say(0, 1, b"unmoved");
    assert!(world.hears(1, b"unmoved"));
    // Les places se libèrent, sans attendre que chacun parte de lui-même.
    world.now += Duration::from_secs(6);
    let hello = Pc::new(100, &[]).keepalive();
    assert_eq!(world.arrive(address("192.0.2.100:5000"), &hello).len(), 1);
}

#[test]
fn a_pc_asks_and_the_relay_answers_in_their_session() {
    let mut world = World::new(1, &[]);
    let from = SocketAddrV4::new(Ipv4Addr::new(10, 91, 0, 9), 4000);
    let relay = SocketAddrV4::new(CONTROL, loquet_control::PORT);
    let ask = |world: &mut World, to, address| {
        let packet = ip::write(from, to, b"question").unwrap();
        let packet = encapsulate(&mut world.pcs[0].relay, &packet);
        world.arrive(address, &packet);
        world.relay.take_questions()
    };
    let home = world.pcs[0].address;
    // Le relais ne transmet rien d'autre, et ne répond qu'à une adresse prouvée.
    let elsewhere = SocketAddrV4::new(Ipv4Addr::new(10, 91, 0, 2), loquet_control::PORT);
    assert!(ask(&mut world, elsewhere, home).is_empty());
    assert!(ask(&mut world, relay, address("198.51.100.9:9")).is_empty());

    let questions = ask(&mut world, relay, home);
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].from, world.key(0));
    assert_eq!(questions[0].message, b"question");
    let mut out = Vec::new();
    world
        .relay
        .answer(&questions[0], b"answer", &mut |to, bytes: &[u8]| {
            out.push((to, bytes.to_vec()));
        });
    assert_eq!(out[0].0, home);
    world.pcs[0].receive(&out[0].1);
    // Après l'en-tête UDP.
    assert_eq!(world.pcs[0].received[0][8..], *b"answer");

    // Un PC trop bavard n'est plus écouté.
    let heard: usize = (0..100).map(|_| ask(&mut world, relay, home).len()).sum();
    assert!(heard < 25, "{heard}");
}

#[test]
fn malformed_inner_packets_are_ignored() {
    let (from, to) = (
        SocketAddrV4::new(Ipv4Addr::new(10, 91, 0, 9), 4000),
        SocketAddrV4::new(CONTROL, loquet_control::PORT),
    );
    let packet = ip::write(from, to, b"hello").unwrap();
    assert_eq!(ip::read(&packet, to), Some((from, &b"hello"[..])));
    for length in 0..packet.len() {
        assert_eq!(ip::read(&packet[..length], to), None);
    }
    for index in 0..packet.len() {
        for value in [0, 1, 0x4f, 0x60, 255] {
            let mut forged = packet.clone();
            forged[index] = value;
            _ = ip::read(&forged, to);
        }
    }
}

mod invitations {
    use loquet_control::{
        Acceptance, Answer, Context, Joining, Key, Refusal, Registered, Request, Sealed, Secret,
    };

    use crate::state::State;

    const NOW: u64 = 1_000_000;
    const ADMIN: Key = Key([1; 32]);
    const FRIEND: Key = Key([2; 32]);
    const OTHER: Key = Key([3; 32]);

    /// Un relais avec un premier PC, qui peut inviter.
    fn relay() -> State {
        let mut state = State::default();
        state.choose_network(None).unwrap();
        let ticket = Secret::random().unwrap().ticket();
        let address = state.invite(ticket, None, 3600, NOW).unwrap();
        let join = Request::Join {
            ticket,
            request: None,
        };
        let registered = Registered {
            address,
            admin: true,
        };
        let joined = Answer::Joined {
            registered,
            reply: None,
        };
        assert_eq!(state.answer(ADMIN, join.clone(), NOW), joined);
        // Le même PC peut répéter sa demande, un autre arrive trop tard.
        assert_eq!(state.answer(ADMIN, join.clone(), NOW), joined);
        let unknown = Answer::Refused(Refusal::UnknownInvitation);
        assert_eq!(state.answer(OTHER, join, NOW), unknown);
        state
    }

    fn sealed(secret: &Secret) -> (Sealed, Sealed) {
        let key = Key([9; 32]);
        let context = Context {
            relay: key,
            inviter: key,
            guest: key,
        };
        let address = [10, 1, 0, 2].into();
        let joining = Joining {
            address,
            name: String::new(),
        };
        (
            secret.seal_joining(&joining, &context).unwrap(),
            secret
                .seal_acceptance(&Acceptance { address }, &context)
                .unwrap(),
        )
    }

    /// `inviter` invite, et `guest` répond.
    fn invite(state: &mut State, inviter: Key, guest: Key) -> (Request, Request, Answer) {
        let secret = Secret::random().unwrap();
        let ticket = secret.ticket();
        let (request, reply) = sealed(&secret);
        let invite = Request::Invite {
            ticket,
            seconds: 3600,
        };
        let invited = state.answer(inviter, invite.clone(), NOW);
        assert!(matches!(invited, Answer::Invited { .. }), "{invited:?}");
        assert_eq!(state.answer(inviter, invite, NOW), invited);
        let join = Request::Join {
            ticket,
            request: Some(request),
        };
        let accept = Request::Accept {
            ticket,
            key: guest,
            reply,
        };
        let answer = state.answer(guest, join.clone(), NOW);
        (join, accept, answer)
    }

    #[test]
    fn a_friend_joins_once_the_inviter_accepts() {
        let mut state = relay();
        let (join, accept, answer) = invite(&mut state, ADMIN, FRIEND);
        assert_eq!(answer, Answer::Waiting);
        assert!(state.pairs().is_empty());
        assert!(state.heard_keys().contains(&FRIEND));
        let Answer::Next(Some(arrival)) = state.answer(ADMIN, Request::Next, NOW) else {
            panic!("nobody");
        };
        assert_eq!(arrival.key, FRIEND);
        assert_eq!(state.answer(OTHER, Request::Next, NOW), Answer::Next(None));

        // Seul l'invitant accepte, et seulement celui qui a répondu.
        let unknown = Answer::Refused(Refusal::UnknownInvitation);
        for from in [FRIEND, OTHER] {
            assert_eq!(state.answer(from, accept.clone(), NOW), unknown);
        }
        assert_eq!(state.answer(OTHER, join.clone(), NOW), unknown);
        assert_eq!(state.answer(ADMIN, accept.clone(), NOW), Answer::Done);
        assert_eq!(state.answer(ADMIN, accept, NOW), Answer::Done);
        assert_eq!(state.pairs(), [(ADMIN, FRIEND)]);
        assert_eq!(state.answer(ADMIN, Request::Next, NOW), Answer::Next(None));
        // La réponse attend un PC éteint plusieurs jours.
        let joined = state.answer(FRIEND, join.clone(), NOW + 5 * 24 * 3600);
        assert!(matches!(joined, Answer::Joined { reply: Some(_), .. }));

        // Séparés, l'ami est oublié, et l'ancienne invitation ne le ramène pas.
        let separate = Request::Separate { key: FRIEND };
        for _ in 0..2 {
            assert_eq!(state.answer(ADMIN, separate.clone(), NOW), Answer::Done);
        }
        assert_eq!(state.heard_keys(), [ADMIN]);
        assert_eq!(state.answer(FRIEND, join, NOW), unknown);
    }

    #[test]
    fn an_admin_registers_a_phone_by_itself() {
        let mut state = relay();
        let (_, accept, _) = invite(&mut state, ADMIN, FRIEND);
        state.answer(ADMIN, accept, NOW);
        let open = |state: &mut State, from: Key| {
            let ticket = Secret::random().unwrap().ticket();
            let answer = state.answer(
                from,
                Request::Invite {
                    ticket,
                    seconds: 600,
                },
                NOW,
            );
            (ticket, answer)
        };
        let (ticket, invited) = open(&mut state, ADMIN);
        let unknown = Answer::Refused(Refusal::UnknownInvitation);
        let register = Request::Register { ticket, key: OTHER };
        assert_eq!(state.answer(FRIEND, register.clone(), NOW), unknown);
        // La clé d'un PC déjà là, qui n'a rien demandé, puis celle de l'invitant.
        let refused = Answer::Refused(Refusal::NotAllowed);
        for key in [FRIEND, ADMIN] {
            let taken = Request::Register { ticket, key };
            assert_eq!(state.answer(ADMIN, taken, NOW), refused);
        }
        for _ in 0..2 {
            assert_eq!(state.answer(ADMIN, register.clone(), NOW), Answer::Done);
        }
        let another = Request::Register {
            ticket,
            key: Key([4; 32]),
        };
        assert_eq!(state.answer(ADMIN, another, NOW), unknown);
        let Answer::Hello(Some(phone)) = state.answer(OTHER, Request::Hello, NOW) else {
            panic!("unknown phone");
        };
        assert_eq!(
            Answer::Invited {
                address: phone.address
            },
            invited
        );
        assert!(!phone.admin);
        assert_eq!(state.pairs(), [(ADMIN, FRIEND), (ADMIN, OTHER)]);
        state.answer(ADMIN, Request::Separate { key: OTHER }, NOW);
        assert!(!state.heard_keys().contains(&OTHER));

        // Sans administrer le relais, on n'y amène personne.
        let (ticket, _) = open(&mut state, FRIEND);
        let register = Request::Register { ticket, key: OTHER };
        assert_eq!(state.answer(FRIEND, register, NOW), refused);
        assert!(!state.heard_keys().contains(&OTHER));
    }

    #[test]
    fn only_an_admin_brings_a_new_key() {
        let mut state = relay();
        let (_, accept, _) = invite(&mut state, ADMIN, FRIEND);
        state.answer(ADMIN, accept, NOW);
        let (_, accept, answer) = invite(&mut state, FRIEND, OTHER);
        assert_eq!(answer, Answer::Refused(Refusal::NotAllowed));
        let unknown = Answer::Refused(Refusal::UnknownInvitation);
        assert_eq!(state.answer(FRIEND, accept, NOW), unknown);

        // Mais n'importe qui se relie à une clé déjà là.
        let (_, accept, _) = invite(&mut state, ADMIN, OTHER);
        state.answer(ADMIN, accept, NOW);
        let (_, accept, answer) = invite(&mut state, FRIEND, OTHER);
        assert_eq!(answer, Answer::Waiting);
        assert_eq!(state.answer(FRIEND, accept, NOW), Answer::Done);
        assert_eq!(state.pairs().len(), 3);
        // Un inconnu n'invite personne.
        let invite = Request::Invite {
            ticket: Secret::random().unwrap().ticket(),
            seconds: 1,
        };
        let refused = state.answer(Key([8; 32]), invite, NOW);
        assert_eq!(refused, Answer::Refused(Refusal::NotRegistered));
    }

    #[test]
    fn an_invitation_ends() {
        let mut state = relay();
        let secret = Secret::random().unwrap();
        let ticket = secret.ticket();
        let (request, reply) = sealed(&secret);
        let join = Request::Join {
            ticket,
            request: Some(request),
        };
        let invite = Request::Invite {
            ticket,
            seconds: 60,
        };
        let unknown = Answer::Refused(Refusal::UnknownInvitation);
        state.answer(ADMIN, invite.clone(), NOW);
        assert_eq!(state.answer(FRIEND, join.clone(), NOW + 60), unknown);

        // Expirée entre la réponse de l'ami et l'accord de l'invitant.
        state.answer(ADMIN, invite.clone(), NOW);
        assert_eq!(state.answer(FRIEND, join.clone(), NOW), Answer::Waiting);
        let accept = Request::Accept {
            ticket,
            key: FRIEND,
            reply,
        };
        assert_eq!(state.answer(ADMIN, accept, NOW + 60), unknown);
        assert_eq!(state.heard_keys(), [ADMIN]);

        // Annulée, mais pas par un autre.
        state.answer(ADMIN, invite, NOW);
        state.answer(OTHER, Request::Cancel { ticket }, NOW);
        assert_eq!(state.answer(FRIEND, join.clone(), NOW), Answer::Waiting);
        state.answer(ADMIN, Request::Cancel { ticket }, NOW);
        assert_eq!(state.answer(FRIEND, join, NOW), unknown);
    }

    #[test]
    fn invitations_are_bounded() {
        let mut state = relay();
        let invite = || Request::Invite {
            ticket: Secret::random().unwrap().ticket(),
            seconds: u32::MAX,
        };
        let mut answers = (0..30).map(|_| state.answer(ADMIN, invite(), NOW));
        assert!(
            answers
                .by_ref()
                .take(20)
                .all(|a| matches!(a, Answer::Invited { .. }))
        );
        assert!(answers.all(|answer| answer == Answer::Refused(Refusal::Full)));
        state.expire(NOW + u64::from(loquet_control::MAX_LIFETIME));
        assert_eq!(state.open_invitations(), 0);
    }

    #[test]
    fn the_network_stays_once_chosen() {
        let mut state = relay();
        let control = state.control();
        // Le réseau est tiré au hasard : celui-ci n'est jamais le même.
        let other = [10, control.octets()[1] ^ 1, 0, 0];
        assert!(state.choose_network(Some(other.into())).is_err());
        state.choose_network(None).unwrap();
        assert_eq!(state.control(), control);
        assert!(control.is_private());
    }
}

#[test]
fn junk_from_a_friend_does_not_lose_a_pc_that_moves() {
    let mut world = World::new(2, &[(0, 1)]);
    world.say(0, 1, b"hello");
    // L'ami connaît l'index qu'Alice écrit sur ce qu'elle lui envoie.
    let key = world.key(1);
    let packet = world.pcs[0].encrypt(key, b"index");
    let Some(Packet::Data { receiver }) = Packet::parse(&packet) else {
        panic!("not data");
    };
    let mut junk = vec![0; 200];
    junk[0] = 4;
    junk[4..8].copy_from_slice(&receiver.to_le_bytes());
    let elsewhere = address("203.0.113.66:6");
    for _ in 0..100 {
        world.now += Duration::from_millis(500);
        world.arrive(elsewhere, &junk);
    }
    world.pcs[0].address = address("198.51.100.1:1");
    let keepalive = world.pcs[0].keepalive();
    world.arrive(elsewhere, &junk);
    world.send(0, keepalive);
    assert_eq!(world.is_at(0), Some(world.pcs[0].address));
}

#[test]
fn numbers_start_again_without_taking_one_in_use() {
    let mut world = World::new(2, &[(0, 1)]);
    let keys = [world.key(0), world.key(1)];
    world.relay.skip_to((1 << 24) - 1);
    // Le dernier numéro que `boringtun` distingue, puis ceux du début, dont deux sont pris.
    for number in 10..14 {
        let newcomer = Pc::new(number, &[]);
        let mut known = keys.to_vec();
        known.push(newcomer.key());
        world.relay.allow(&known, &[(keys[0], keys[1])], world.now);
        let mut newcomer = newcomer;
        let hello = newcomer.keepalive();
        let out = world.arrive(newcomer.address, &hello);
        let answers = newcomer.receive(&out[0].1);
        for answer in answers {
            world.arrive(newcomer.address, &answer);
        }
        let keepalive = newcomer.keepalive();
        world.arrive(newcomer.address, &keepalive);
        let presence = world.relay.presence(&newcomer.key(), world.now);
        assert_eq!(presence.map(|p| p.address), Some(newcomer.address));
        // Les deux premiers PC gardent leur session.
        for pc in 0..2 {
            let keepalive = world.pcs[pc].keepalive();
            world.send(pc, keepalive);
            assert_eq!(world.is_at(pc), Some(world.pcs[pc].address));
        }
        world.say(0, 1, b"unmoved");
        assert!(world.hears(1, b"unmoved"));
    }
}
