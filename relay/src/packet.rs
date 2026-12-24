//! Ce qu'un paquet WireGuard laisse voir sans clé : son type et ses index.

/// Un paquet bien formé. Le reste n'est jamais lu.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Packet {
    Initiation { sender: u32 },
    Response { sender: u32, receiver: u32 },
    Cookie { receiver: u32 },
    Data { receiver: u32 },
}

pub const INITIATION_BYTES: usize = 148;

impl Packet {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let kind = u32_at(bytes, 0)?;
        match (kind, bytes.len()) {
            (1, INITIATION_BYTES) => Some(Self::Initiation {
                sender: u32_at(bytes, 4)?,
            }),
            (2, 92) => Some(Self::Response {
                sender: u32_at(bytes, 4)?,
                receiver: u32_at(bytes, 8)?,
            }),
            (3, 64) => Some(Self::Cookie {
                receiver: u32_at(bytes, 4)?,
            }),
            (4, 32..) => Some(Self::Data {
                receiver: u32_at(bytes, 4)?,
            }),
            _ => None,
        }
    }
}

fn u32_at(bytes: &[u8], start: usize) -> Option<u32> {
    let bytes = bytes.get(start..start + 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}
