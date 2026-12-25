//! `loquet relay phone` : ajouter un téléphone, qui n'a que l'application WireGuard.
//!
//! Sa clé est créée ici, et ne va qu'à l'écran ou sur la sortie : `loquetd` et le relais n'en
//! connaissent que la partie publique. Voir l'ADR 13.

use std::{
    fs,
    io::{self, IsTerminal as _, Write as _},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use loquet::protocol::{PhoneLink, Progress, Request, Response};
use loquet_control::Key;
use qrcode::{Color, EcLevel, QrCode};
use ratatui::crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{Event, KeyCode, KeyEventKind, KeyModifiers, read},
    execute, queue,
    style::{Color as Ink, Print, ResetColor, SetBackgroundColor, SetForegroundColor},
    terminal::{
        Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode,
        enable_raw_mode, size,
    },
};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{ask, messages::Messages, relay};

/// Le temps d'une réponse du relais, largement : la commande abandonne avant.
const LIFETIME: u32 = 10 * 60;

/// Le bord blanc sans lequel un QR code ne se lit pas.
const MARGIN: usize = 4;

pub fn add(
    member: String,
    group: Option<String>,
    relay: Option<String>,
    messages: &Messages,
) -> Result<String, String> {
    let mut secret = [0; 32];
    getrandom::getrandom(&mut secret).map_err(|error| error.to_string())?;
    let secret = StaticSecret::from(secret);
    let request = Request::RelayInvite {
        member: member.clone(),
        group,
        relay,
        seconds: LIFETIME,
        phone: Some(Key(PublicKey::from(&secret).to_bytes())),
    };
    let ticket = relay::start(&request, messages)?;
    eprintln!("{}", messages.contacting_relay);
    let mut progress = relay::wait(&ticket, messages)?;
    if matches!(progress, Progress::Contacting) {
        let only = Some(ticket);
        let cancel = Request::RelayCancel {
            member: member.clone(),
            only,
        };
        if !matches!(ask(&cancel, messages)?, Response::Refused(_)) {
            return Err(messages.phone_silent.to_owned());
        }
        // Le relais vient de répondre.
        progress = relay::wait(&ticket, messages)?;
    }
    let link = match progress {
        Progress::Phone(link) => link,
        Progress::Failed(failure) => {
            return Err(relay::describe_failure(&failure, messages).to_owned());
        }
        _ => return Err(messages.phone_silent.to_owned()),
    };
    let config = config(&link, &own_name(), &secret);
    let added = messages.phone_added.replace("{}", &link.device);
    if io::stdout().is_terminal() {
        let shown = QrCode::with_error_correction_level(&config, EcLevel::L)
            .map_err(io::Error::other)
            .and_then(|code| show(&code, &member, messages));
        shown.map_err(|error| format!("{error}\n{added}"))?;
        return Ok(added);
    }
    eprintln!("{added}\n{}", messages.phone_secret);
    Ok(config.trim_end().to_owned())
}

/// Le nom de ce PC, en un seul mot.
fn own_name() -> String {
    let name = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let name = name.split('.').next().unwrap_or_default();
    let name: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if name.is_empty() {
        "pc".to_owned()
    } else {
        name
    }
}

/// Au format de WireGuard. Le relais n'est joint que pour la session : seul ce PC l'est
/// vraiment, et le reste du téléphone ne passe pas par là.
fn config(link: &PhoneLink, pc: &str, secret: &StaticSecret) -> String {
    // L'application WireGuard ne lit pas cette ligne, celle de Loquet si.
    let page = link
        .page
        .map(|port| format!(" http://{}:{port}/", link.pc_address));
    let page = page.unwrap_or_default();
    format!(
        "# Loquet = {pc}{page}
[Interface]
PrivateKey = {}
Address = {}/32

[Peer]
PublicKey = {}
AllowedIPs = {}/32
Endpoint = {}
PersistentKeepalive = 25

[Peer]
PublicKey = {}
AllowedIPs = {}/32
Endpoint = {}
",
        STANDARD.encode(secret.to_bytes()),
        link.address,
        link.relay,
        link.control,
        link.endpoint,
        link.pc,
        link.pc_address,
        link.endpoint,
    )
}

/// Deux carrés l'un sur l'autre par lettre, bord compris.
fn lines(code: &QrCode) -> Vec<String> {
    let width = code.width();
    let is_dark = |x: usize, y: usize| {
        let inside = |at: usize| (MARGIN..MARGIN + width).contains(&at);
        inside(x) && inside(y) && code[(x - MARGIN, y - MARGIN)] == Color::Dark
    };
    let whole = width + 2 * MARGIN;
    let line = |y: usize| {
        let letters = (0..whole).map(|x| match (is_dark(x, y), is_dark(x, y + 1)) {
            (true, true) => '█',
            (true, false) => '▀',
            (false, true) => '▄',
            (false, false) => ' ',
        });
        letters.collect()
    };
    (0..whole).step_by(2).map(line).collect()
}

/// Rend le terminal comme il était, même après une erreur.
struct Screen;

impl Drop for Screen {
    fn drop(&mut self) {
        _ = execute!(io::stdout(), ResetColor, Show, LeaveAlternateScreen);
        _ = disable_raw_mode();
    }
}

/// Sur un écran à part : le code ne reste pas dans l'historique du terminal.
fn show(code: &QrCode, member: &str, messages: &Messages) -> io::Result<()> {
    let code = lines(code);
    let member = member.escape_debug().to_string();
    let scan = messages.phone_scan.replacen("{}", &member, 1);
    let needed = (code[0].chars().count(), code.len() + scan.lines().count());
    let too_small = messages
        .phone_too_small
        .replace("{columns}", &needed.0.to_string())
        .replace("{rows}", &needed.1.to_string());

    enable_raw_mode()?;
    let _screen = Screen;
    execute!(io::stdout(), EnterAlternateScreen, Hide)?;
    loop {
        let (columns, rows) = size()?;
        let fits = usize::from(columns) >= needed.0 && usize::from(rows) >= needed.1;
        let mut out = io::stdout().lock();
        queue!(out, ResetColor, Clear(ClearType::All), MoveTo(0, 0))?;
        for line in if fits { &scan } else { &too_small }.lines() {
            queue!(out, Print(line), Print("\r\n"))?;
        }
        if fits {
            // Toujours noir sur blanc : beaucoup d'appareils ne lisent pas l'inverse.
            let black = Ink::Rgb { r: 0, g: 0, b: 0 };
            let white = Ink::Rgb {
                r: 255,
                g: 255,
                b: 255,
            };
            let first = needed.1 - code.len();
            for (row, line) in code.iter().enumerate() {
                let row = u16::try_from(first + row).map_err(io::Error::other)?;
                queue!(
                    out,
                    MoveTo(0, row),
                    SetForegroundColor(black),
                    SetBackgroundColor(white),
                    Print(line)
                )?;
            }
            queue!(out, ResetColor)?;
        }
        out.flush()?;
        drop(out);
        loop {
            match read()? {
                Event::Resize(..) => break,
                Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                    KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q') => return Ok(()),
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        return Ok(());
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_phone_reaches_the_relay_and_this_pc_only() {
        let link = PhoneLink {
            device: "bob-telephone".to_owned(),
            address: [10, 91, 0, 3].into(),
            relay: Key([8; 32]),
            endpoint: "relais.example.org:51877".to_owned(),
            control: [10, 91, 0, 1].into(),
            pc: Key([1; 32]),
            pc_address: [10, 91, 0, 2].into(),
            page: Some(7070),
        };
        let secret = StaticSecret::from([7; 32]);
        let config = config(&link, "mon-pc", &secret);
        let values = |name: &str| -> Vec<&str> {
            let lines = config.lines();
            lines
                .filter_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
                .collect()
        };
        assert_eq!(values("AllowedIPs"), ["10.91.0.1/32", "10.91.0.2/32"]);
        assert_eq!(values("Endpoint"), [&link.endpoint; 2]);
        assert_eq!(values("Address"), ["10.91.0.3/32"]);

        assert_eq!(
            config.lines().next(),
            Some("# Loquet = mon-pc http://10.91.0.2:7070/")
        );

        // Une adresse de serveur bien plus longue tient encore dans un terminal courant.
        let code = QrCode::with_error_correction_level(config, EcLevel::L).unwrap();
        let shown = lines(&code);
        assert!(shown.len() <= 40, "{}", shown.len());
        let width = code.width() + 2 * MARGIN;
        assert!(shown.iter().all(|line| line.chars().count() == width));
        // Le premier repère, après le bord.
        assert_eq!(
            shown[2].chars().take(12).collect::<String>(),
            "    █▀▀▀▀▀█ "
        );
    }
}
