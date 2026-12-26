//! `loquet relay phone` et `loquet phone` : ajouter un téléphone, qui n'a que l'application WireGuard. L'interface
//! fait la même demande et montre le même QR code.
//!
//! Sa clé est créée ici, et ne va qu'à l'écran ou sur la sortie : `loquetd` et le relais n'en
//! connaissent que la partie publique. Voir l'ADR 13. Sans relais, elle vient du fichier que le
//! serveur a donné au téléphone : voir l'ADR 18.

use std::{
    fs,
    io::{self, IsTerminal as _, Write as _},
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::atomic::AtomicBool,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use loquet::{
    protocol::{Group, LinkInfo, PhoneLink, PhoneRoute, Progress, Request, Response},
    wireguard::{Key as WireguardKey, WireguardConfig, short_name},
};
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

use crate::{
    ask, fetch_links, fetch_status, import,
    messages::Messages,
    relay::{self, Awaited},
};

/// Le temps d'une réponse du relais, largement : la commande abandonne avant.
const LIFETIME: u32 = 10 * 60;

/// Le bord blanc sans lequel un QR code ne se lit pas.
const MARGIN: usize = 4;

/// La demande, et la clé privée du téléphone, qui n'y est pas.
pub fn request(
    member: String,
    group: Option<String>,
    relay: Option<String>,
) -> Result<(Request, StaticSecret), String> {
    let mut secret = [0; 32];
    getrandom::getrandom(&mut secret).map_err(|error| error.to_string())?;
    let secret = StaticSecret::from(secret);
    let request = Request::RelayInvite {
        member,
        group,
        relay,
        seconds: LIFETIME,
        phone: Some(Key(PublicKey::from(&secret).to_bytes())),
    };
    Ok((request, secret))
}

pub fn add(
    member: String,
    group: Option<String>,
    relay: Option<String>,
    messages: &Messages,
) -> Result<String, String> {
    let (request, secret) = request(member.clone(), group, relay)?;
    let ticket = relay::start(&request, messages)?;
    eprintln!("{}", messages.contacting_relay);
    let awaited = Awaited::Phone(member.clone());
    let link = match relay::follow(&ticket, &awaited, &AtomicBool::new(false), messages)? {
        Progress::Phone(link) => link,
        Progress::Failed(failure) => {
            return Err(relay::describe_failure(&failure, messages).to_owned());
        }
        _ => return Err(messages.phone_silent.to_owned()),
    };
    let config = config(&link, &own_name(), &secret);
    let added = messages.phone_added.replace("{}", &link.device);
    if io::stdout().is_terminal() {
        let shown = Shown::new(&config, &member, messages).and_then(|shown| show(&shown));
        shown.map_err(|error| format!("{error}\n{added}"))?;
        return Ok(added);
    }
    eprintln!("{added}\n{}", messages.phone_secret);
    Ok(config.trim_end().to_owned())
}

/// Le fichier qu'une box ou un serveur a donné à un téléphone.
pub struct PhoneFile {
    pub path: PathBuf,
    config: WireguardConfig,
    pub address: Ipv4Addr,
    /// Sa clé publique.
    key: WireguardKey,
}

impl PhoneFile {
    pub fn read(file: &str, messages: &Messages) -> Result<Self, String> {
        let (path, config, _) = import::load(file, messages)?;
        // L'application n'accepte rien d'autre : voir `Pc.kt`.
        let [IpAddr::V4(address)] = config.addresses[..] else {
            return Err(messages.phone_addresses.to_owned());
        };
        let unusable = || messages.invalid_value.replace("{}", "PrivateKey");
        let secret = STANDARD.decode(config.private_key.reveal()).ok();
        let secret = secret.and_then(|secret| <[u8; 32]>::try_from(secret).ok());
        let secret = StaticSecret::from(secret.ok_or_else(unusable)?);
        let key = STANDARD.encode(PublicKey::from(&secret).to_bytes());
        Ok(Self {
            path,
            key: WireguardKey::try_from(key).map_err(|_| unusable())?,
            config,
            address,
        })
    }

    /// Le lien qui mène au même serveur. Celui du groupe choisi, s'il y en a plusieurs.
    pub fn link<'a>(
        &self,
        group: Option<&str>,
        links: &'a [LinkInfo],
        groups: &[&Group],
    ) -> Option<&'a LinkInfo> {
        let server = self.config.server_key.to_string();
        let is_same = |link: &&LinkInfo| !link.relay && link.server_key.as_ref() == Some(&server);
        let chosen = groups.iter().find(|known| Some(&*known.name) == group);
        let chosen = chosen.and_then(|group| group.link.as_ref());
        let mut same = links.iter().filter(is_same);
        let wanted = same.clone().find(|link| Some(&link.name) == chosen);
        wanted.or_else(|| same.next())
    }

    /// Un nom que ce membre n'a pas encore, ou celui de l'appareil qui a déjà cette adresse.
    pub fn device(&self, member: &str, groups: &[&Group]) -> String {
        let members = groups.iter().flat_map(|group| &group.members);
        let devices = members
            .filter(|known| known.name == member)
            .flat_map(|known| &known.devices);
        let devices: Vec<_> = devices.collect();
        let address = IpAddr::from(self.address);
        if let Some(known) = devices.iter().find(|d| d.addresses.contains(&address)) {
            return known.name.clone();
        }
        // Assez court pour un nom simple, même numéroté.
        let member: String = member.chars().take(30).collect();
        let name = format!("{}-telephone", member.trim_end());
        let others = (2..).map(|number| format!("{name}-{number}"));
        let mut names = [name.clone()].into_iter().chain(others);
        let is_free = |name: &String| devices.iter().all(|device| device.name != *name);
        names.find(is_free).expect("names never run out")
    }

    pub fn request(&self, member: String, device: String, group: String, link: &str) -> Request {
        Request::PhoneAdd {
            member,
            device,
            group,
            link: link.to_owned(),
            server_key: self.config.server_key.clone(),
            key: self.key.clone(),
            address: self.address,
        }
    }

    /// La même config, réduite à ce PC : ni DNS, ni le reste d'Internet.
    fn reduced(&self, route: &PhoneRoute, pc: &str) -> String {
        let config = &self.config;
        let mut text = header(pc, route.pc_address, route.page);
        text += &format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/32\n",
            config.private_key.reveal(),
            self.address
        );
        if let Some(mtu) = config.mtu {
            text += &format!("MTU = {mtu}\n");
        }
        text += &format!("\n[Peer]\nPublicKey = {}\n", config.server_key);
        if let Some(key) = &config.preshared_key {
            text += &format!("PresharedKey = {}\n", key.reveal());
        }
        text += &format!(
            "AllowedIPs = {}/32\nEndpoint = {}\nPersistentKeepalive = 25\n",
            route.pc_address, config.endpoint
        );
        text
    }

    pub fn shown(
        &self,
        route: &PhoneRoute,
        member: &str,
        messages: &Messages,
    ) -> io::Result<Shown> {
        Shown::new(&self.reduced(route, &own_name()), member, messages)
    }
}

/// Les groupes où l'interface et la commande peuvent mettre un appareil de ce lien. S'il n'y en
/// a aucun, celui qui sera créé.
pub fn groups_on(link: &str, groups: &[&Group]) -> Vec<String> {
    let groups = groups.iter().filter(|group| !group.permanent);
    let on_link = groups.filter(|group| group.link.as_deref() == Some(link));
    let names: Vec<String> = on_link.map(|group| group.name.clone()).collect();
    if names.is_empty() {
        vec![short_name(link).to_owned()]
    } else {
        names
    }
}

/// Le téléphone que connaît déjà la box, ou le serveur, d'un lien.
pub fn add_from_file(
    file: &str,
    member: String,
    group: Option<String>,
    device: Option<String>,
    messages: &Messages,
) -> Result<String, String> {
    let phone = PhoneFile::read(file, messages)?;
    let links = fetch_links(messages)?;
    let status = fetch_status(messages)?;
    let groups: Vec<&Group> = status.groups.iter().collect();
    let link = phone.link(group.as_deref(), &links, &groups);
    let link = &link.ok_or(messages.phone_unknown_server)?.name;
    let group = match (group, groups_on(link, &groups).as_slice()) {
        (Some(group), _) => group,
        (None, [only]) => only.clone(),
        (None, several) => {
            let several = several.join(", ");
            return Err(messages.phone_several_groups.replace("{}", &several));
        }
    };
    let device = device.unwrap_or_else(|| phone.device(&member, &groups));
    let request = phone.request(member.clone(), device.clone(), group, link);
    let route = match ask(&request, messages)? {
        Response::PhoneAdded(route) => route,
        Response::Refused(refusal) => return Err(messages.refusal(&refusal)),
        _ => return Err(messages.version_mismatch.to_owned()),
    };
    let added = messages.phone_file_added.replace("{}", &device);
    if io::stdout().is_terminal() {
        let shown = phone.shown(&route, &member, messages);
        shown
            .and_then(|shown| show(&shown))
            .map_err(|error| format!("{error}\n{added}"))?;
        // Avant la question, qui dit ce qu'on perd en y répondant.
        _ = writeln!(io::stdout(), "{added}");
        if io::stdin().is_terminal() {
            return import::delete_if_agreed(&phone.path, messages);
        }
        return Ok(import::original_left(&phone.path, messages));
    }
    let left = import::original_left(&phone.path, messages);
    eprintln!("{added}\n{}\n{left}", messages.phone_secret);
    Ok(phone.reduced(&route, &own_name()).trim_end().to_owned())
}

/// L'application WireGuard ne lit pas cette ligne, celle de Loquet si.
fn header(pc: &str, address: Ipv4Addr, page: Option<u16>) -> String {
    let page = page.map(|port| format!(" http://{address}:{port}/"));
    format!("# Loquet = {pc}{}\n", page.unwrap_or_default())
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
    let header = header(pc, link.pc_address, link.page);
    format!(
        "{header}[Interface]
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

/// Le QR code, et ce qu'il faut en dire.
pub struct Shown {
    /// Toujours noir sur blanc : beaucoup d'appareils ne lisent pas l'inverse.
    pub code: Vec<String>,
    pub scan: String,
    too_small: &'static str,
}

impl Shown {
    fn new(config: &str, member: &str, messages: &Messages) -> io::Result<Self> {
        let code = QrCode::with_error_correction_level(config, EcLevel::L);
        let member = member.escape_debug().to_string();
        Ok(Self {
            code: lines(&code.map_err(io::Error::other)?),
            scan: messages.phone_scan.replacen("{}", &member, 1),
            too_small: messages.phone_too_small,
        })
    }

    /// Celui du téléphone que le relais vient d'accepter.
    pub fn of(
        link: &PhoneLink,
        secret: &StaticSecret,
        member: &str,
        messages: &Messages,
    ) -> io::Result<Self> {
        Self::new(&config(link, &own_name(), secret), member, messages)
    }

    pub fn columns(&self) -> usize {
        self.code[0].chars().count()
    }

    /// `text` : les lignes que prend l'explication.
    pub fn rows(&self, text: usize) -> usize {
        self.code.len() + text
    }

    pub fn too_small(&self, text: usize) -> String {
        self.too_small
            .replace("{columns}", &self.columns().to_string())
            .replace("{rows}", &self.rows(text).to_string())
    }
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
fn show(shown: &Shown) -> io::Result<()> {
    let (code, scan) = (&shown.code, &shown.scan);
    let first = scan.lines().count();
    let needed = (shown.columns(), shown.rows(first));
    let too_small = shown.too_small(first);

    enable_raw_mode()?;
    let _screen = Screen;
    execute!(io::stdout(), EnterAlternateScreen, Hide)?;
    loop {
        let (columns, rows) = size()?;
        let fits = usize::from(columns) >= needed.0 && usize::from(rows) >= needed.1;
        let mut out = io::stdout().lock();
        queue!(out, ResetColor, Clear(ClearType::All), MoveTo(0, 0))?;
        for line in if fits { scan } else { &too_small }.lines() {
            queue!(out, Print(line), Print("\r\n"))?;
        }
        if fits {
            let black = Ink::Rgb { r: 0, g: 0, b: 0 };
            let white = Ink::Rgb {
                r: 255,
                g: 255,
                b: 255,
            };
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

    const SERVER: &str = "8wRKHSUnkHMSMYp0ObY0uTXmsjnKSZXvzldchvmGGiY=";

    /// Comme en donne une box : tout Internet, et son DNS. Avec une clé de test.
    fn file(address: &str) -> Result<PhoneFile, String> {
        let text = format!(
            "[Interface]\nPrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n\
             Address = {address}\nDNS = 192.168.27.1\nMTU = 1360\n\n\
             [Peer]\nPublicKey = {SERVER}\nEndpoint = box.example.org:51820\n\
             AllowedIPs = 0.0.0.0/0, 192.168.27.64/27, 192.168.1.0/24\n"
        );
        let path = std::env::temp_dir().join(format!(
            "loquet-phone-{}-{}",
            std::process::id(),
            address.len()
        ));
        fs::write(&path, text).unwrap();
        let read = PhoneFile::read(path.to_str().unwrap(), crate::messages::in_language("fr"));
        fs::remove_file(path).unwrap();
        read
    }

    #[test]
    fn a_file_from_a_box_is_reduced_to_this_pc() {
        let route = PhoneRoute {
            pc_address: [192, 168, 27, 65].into(),
            page: Some(7070),
        };
        let phone = file("192.168.27.66/32").ok().unwrap();
        // Le même fichier que `PcTest.kt` donne à l'application.
        assert_eq!(
            phone.reduced(&route, "mon-pc"),
            include_str!("phone_file.conf")
        );
        assert_eq!(
            phone.key.to_string(),
            "j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8="
        );
        for refused in ["192.168.27.66/32, fd00::2/128", "fd00::2/128"] {
            assert!(file(refused).is_err_and(|error| error.contains("une seule adresse")));
        }
    }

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
