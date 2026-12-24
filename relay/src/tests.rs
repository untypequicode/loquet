//! Le relais face à de vrais messages WireGuard, sans réseau.

use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};

use crate::{
    key::Key,
    packet::Packet,
    relay::{MAX_PACKET, Relay},
};

const RELAY_KEY: [u8; 32] = [7; 32];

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
        let mut relay = Relay::new(RELAY_KEY, now);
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
    let hello = stranger.keepalive();
    assert!(world.arrive(stranger.address, &hello).is_empty());
    let hello = stranger.encrypt(world.key(0), b"hello");
    assert!(world.arrive(stranger.address, &hello).is_empty());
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
    let mut relay = Relay::new(RELAY_KEY, world.now);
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
