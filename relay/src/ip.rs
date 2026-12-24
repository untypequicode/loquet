//! Le peu d'IPv4 et d'UDP qu'il faut pour répondre à un PC dans sa session. Le relais n'a pas
//! d'interface réseau : c'est lui qui lit et écrit ces paquets.

use std::net::{Ipv4Addr, SocketAddrV4};

const IP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const UDP: u8 = 17;

/// L'expéditeur et le contenu d'un message UDP entier adressé à `to`.
pub fn read(packet: &[u8], to: SocketAddrV4) -> Option<(SocketAddrV4, &[u8])> {
    let header = packet.get(..IP_HEADER)?;
    let header_length = usize::from(header[0] & 0xf) * 4;
    let length = usize::from(u16_at(header, 2)?);
    // Ni option, ni fragment : un PC n'en envoie pas pour si peu.
    let is_plain = header[0] >> 4 == 4
        && header_length == IP_HEADER
        && u16_at(header, 6)? & 0x3fff == 0
        && header[9] == UDP;
    let message = packet.get(IP_HEADER..length).filter(|_| is_plain)?;
    let from = SocketAddrV4::new(address_at(header, 12)?, u16_at(message, 0)?);
    let target = SocketAddrV4::new(address_at(header, 16)?, u16_at(message, 2)?);
    let payload = message.get(UDP_HEADER..usize::from(u16_at(message, 4)?))?;
    (target == to && from.port() != 0).then_some((from, payload))
}

/// Rien si le contenu est trop long.
pub fn write(from: SocketAddrV4, to: SocketAddrV4, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_length = u16::try_from(UDP_HEADER + payload.len()).ok()?;
    let length = u16::try_from(IP_HEADER + UDP_HEADER + payload.len()).ok()?;
    let mut packet = vec![0; IP_HEADER];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&length.to_be_bytes());
    packet[8] = 64;
    packet[9] = UDP;
    packet[12..16].copy_from_slice(&from.ip().octets());
    packet[16..20].copy_from_slice(&to.ip().octets());
    let checksum = checksum(&packet);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());

    packet.extend(from.port().to_be_bytes());
    packet.extend(to.port().to_be_bytes());
    packet.extend(udp_length.to_be_bytes());
    // Sans somme de contrôle, ce que permet UDP sur IPv4 : WireGuard protège déjà le tout.
    packet.extend([0, 0]);
    packet.extend(payload);
    Some(packet)
}

fn checksum(header: &[u8]) -> u16 {
    let (words, _) = header.as_chunks();
    let words = words.iter().map(|word| u16::from_be_bytes(*word));
    let sum: u32 = words.map(u32::from).sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    !((sum & 0xffff) + (sum >> 16)) as u16
}

fn u16_at(bytes: &[u8], start: usize) -> Option<u16> {
    let bytes = bytes.get(start..start + 2)?;
    Some(u16::from_be_bytes(bytes.try_into().ok()?))
}

fn address_at(bytes: &[u8], start: usize) -> Option<Ipv4Addr> {
    let bytes: [u8; 4] = bytes.get(start..start + 4)?.try_into().ok()?;
    Some(bytes.into())
}
