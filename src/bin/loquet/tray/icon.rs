//! Les quatre icônes, distinctes par leur forme : le logo, dont seules les fentes et la
//! couleur changent. Décalées, rien n'est ouvert ; alignées, un accès passe ; sans fente, tout
//! est coupé ; un anneau vide, Loquet ne répond pas. Les couleurs sont moyennes, pour se voir
//! sur une barre claire ou sombre : beaucoup ne recolorent pas les icônes.
//!
//! Les fichiers SVG sont dans `icons/`. Les dessins d'ici servent aux barres qui
//! ignorent `IconThemePath`.

use loquet::protocol::{Status, TunnelState};

use super::menu;

#[derive(Clone, Copy, PartialEq)]
pub enum Icon {
    Closed,
    Open,
    Lockdown,
    Unreachable,
}

/// Le petit signe ajouté dans un coin pendant un tunnel complet, par les barres qui savent
/// le faire. Le logo garde son sens : il ne parle que des accès.
pub fn overlay(status: &Result<Status, String>) -> &'static str {
    let tunnel = status
        .as_ref()
        .ok()
        .and_then(|status| status.full_tunnel.as_ref());
    match tunnel.map(|tunnel| tunnel.state) {
        None | Some(TunnelState::Off) => "",
        Some(TunnelState::Blocked | TunnelState::Direct) => "loquet-tunnel-down",
        Some(TunnelState::Connecting | TunnelState::Active) => "loquet-tunnel",
    }
}

const SIDE: usize = 16;

/// 16, 32 et 48 pixels.
const SCALES: [usize; 3] = [1, 2, 3];

impl Icon {
    pub fn of(status: &Result<Status, String>) -> Self {
        match status {
            Err(_) => Self::Unreachable,
            Ok(status) if status.lockdown => Self::Lockdown,
            Ok(status) if menu::count(status) > 0 => Self::Open,
            Ok(_) => Self::Closed,
        }
    }

    /// Le nom du fichier SVG. Sans `-symbolic` : une barre qui recolore ces icônes-là
    /// effacerait les couleurs.
    pub fn name(self) -> &'static str {
        match self {
            Self::Closed => "loquet-closed",
            Self::Open => "loquet-open",
            Self::Lockdown => "loquet-lockdown",
            Self::Unreachable => "loquet-unreachable",
        }
    }

    /// Largeur, hauteur et pixels ARGB, dans l'ordre des octets du réseau.
    pub fn pixmaps(self) -> Vec<(i32, i32, Vec<u8>)> {
        let pixmap = |scale: usize| {
            let side = SIDE * scale;
            let rows = (0..side).map(|y| self.drawing()[y / scale].as_bytes());
            let pixels = rows.flat_map(|row| (0..side).map(move |x| color(row[x / scale])));
            (side as i32, side as i32, pixels.flatten().collect())
        };
        SCALES.map(pixmap).into()
    }

    fn drawing(self) -> [&'static str; SIDE] {
        match self {
            Self::Closed => CLOSED,
            Self::Open => OPEN,
            Self::Lockdown => LOCKDOWN,
            Self::Unreachable => UNREACHABLE,
        }
    }
}

fn color(pixel: u8) -> [u8; 4] {
    match pixel {
        b'g' => [0xff, 0x85, 0x85, 0x8d],
        b'a' => [0xff, 0xc9, 0x82, 0x00],
        b'r' => [0xff, 0xe5, 0x48, 0x4d],
        _ => [0; 4],
    }
}

const CLOSED: [&str; SIDE] = [
    "......gggg......",
    "...gg.gggg.gg...",
    "..ggg.gggg.ggg..",
    ".gggg.gggg.gggg.",
    ".gggg.gggg.gggg.",
    "ggggg......ggggg",
    "ggggg.gggg.ggggg",
    "ggggg.gggg.ggggg",
    "ggggg.gggg.ggggg",
    "......gggg.ggggg",
    "ggggg.gggg......",
    ".gggg.gggg.gggg.",
    ".gggg.gggg.gggg.",
    "..ggg.gggg.ggg..",
    "...gg.gggg.gg...",
    "......gggg......",
];

const OPEN: [&str; SIDE] = [
    "......aaaa......",
    "...aa.aaaa.aa...",
    "..aaa.aaaa.aaa..",
    ".aaaa.aaaa.aaaa.",
    ".aaaa.aaaa.aaaa.",
    "aaaaa.aaaa.aaaaa",
    "aaaaa.aaaa.aaaaa",
    "................",
    "aaaaa.aaaa.aaaaa",
    "aaaaa.aaaa.aaaaa",
    "aaaaa.aaaa.aaaaa",
    ".aaaa.aaaa.aaaa.",
    ".aaaa.aaaa.aaaa.",
    "..aaa.aaaa.aaa..",
    "...aa.aaaa.aa...",
    "......aaaa......",
];

const LOCKDOWN: [&str; SIDE] = [
    "......rrrr......",
    "...rr.rrrr.rr...",
    "..rrr.rrrr.rrr..",
    ".rrrr.rrrr.rrrr.",
    ".rrrr.rrrr.rrrr.",
    "rrrrr.rrrr.rrrrr",
    "rrrrr.rrrr.rrrrr",
    "rrrrr.rrrr.rrrrr",
    "rrrrr.rrrr.rrrrr",
    "rrrrr.rrrr.rrrrr",
    "rrrrr.rrrr.rrrrr",
    ".rrrr.rrrr.rrrr.",
    ".rrrr.rrrr.rrrr.",
    "..rrr.rrrr.rrr..",
    "...rr.rrrr.rr...",
    "......rrrr......",
];

const UNREACHABLE: [&str; SIDE] = [
    ".....gggggg.....",
    "...gggggggggg...",
    "..gggg....gggg..",
    ".ggg........ggg.",
    ".gg..........gg.",
    "ggg..........ggg",
    "gg............gg",
    "gg............gg",
    "gg............gg",
    "gg............gg",
    "ggg..........ggg",
    ".gg..........gg.",
    ".ggg........ggg.",
    "..gggg....gggg..",
    "...gggggggggg...",
    ".....gggggg.....",
];
