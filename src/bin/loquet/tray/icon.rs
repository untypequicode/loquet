//! Les quatre icônes, distinctes par leur forme. Un bord sombre autour d'un fond clair
//! les garde lisibles sur toute barre : beaucoup ne recolorent pas les icônes.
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
/// le faire. Le cadenas garde son sens : il ne parle que des accès.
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
            Ok(status) if menu::openings(status).next().is_some() => Self::Open,
            Ok(_) => Self::Closed,
        }
    }

    /// Le nom du fichier SVG. Sans `-symbolic` : une barre qui recolore ces icônes-là
    /// confondrait le bord et le fond.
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
        b'#' => [0xff, 0x1c, 0x1c, 0x1e],
        b'o' => [0xff, 0xf4, 0xf4, 0xf5],
        b'y' => [0xff, 0xff, 0xc2, 0x3d],
        b'r' => [0xff, 0xe5, 0x48, 0x4d],
        _ => [0; 4],
    }
}

const CLOSED: [&str; SIDE] = [
    ".....######.....",
    "....#oooooo#....",
    "...#oo####oo#...",
    "...#oo#..#oo#...",
    "...#oo#..#oo#...",
    "...#oo#..#oo#...",
    "..############..",
    ".#oooooooooooo#.",
    ".#oooooooooooo#.",
    ".#ooooo##ooooo#.",
    ".#ooooo##ooooo#.",
    ".#ooooo##ooooo#.",
    ".#oooooooooooo#.",
    ".#oooooooooooo#.",
    "..############..",
    "................",
];

const OPEN: [&str; SIDE] = [
    "........######..",
    ".......#yyyyyy#.",
    "......#yy####yy#",
    "......#yy#..#yy#",
    "......#yy#..#yy#",
    "......#yy#...##.",
    ".##########.....",
    "#yyyyyyyyyy#....",
    "#yyyyyyyyyy#....",
    "#yyyy##yyyy#....",
    "#yyyy##yyyy#....",
    "#yyyy##yyyy#....",
    "#yyyyyyyyyy#....",
    "#yyyyyyyyyy#....",
    ".##########.....",
    "................",
];

const LOCKDOWN: [&str; SIDE] = [
    ".....######.....",
    "...##rrrrrr##...",
    "..#rrrrrrrrrr#..",
    ".#rrrrrrrrrrrr#.",
    ".#rrrrrrrrrrrr#.",
    "#rrrrrrrrrrrrrr#",
    "#rroooooooooorr#",
    "#rroooooooooorr#",
    "#rroooooooooorr#",
    "#rroooooooooorr#",
    "#rrrrrrrrrrrrrr#",
    ".#rrrrrrrrrrrr#.",
    ".#rrrrrrrrrrrr#.",
    "..#rrrrrrrrrr#..",
    "...##rrrrrr##...",
    ".....######.....",
];

const UNREACHABLE: [&str; SIDE] = [
    ".......##.......",
    "......#oo#......",
    "......#oo#......",
    ".....#oooo#.....",
    ".....#oooo#.....",
    "....#oo##oo#....",
    "....#oo##oo#....",
    "...#ooo##ooo#...",
    "...#ooo##ooo#...",
    "..#oooo##oooo#..",
    "..#oooooooooo#..",
    ".#ooooo##ooooo#.",
    ".#ooooo##ooooo#.",
    "#oooooooooooooo#",
    "#oooooooooooooo#",
    ".##############.",
];
