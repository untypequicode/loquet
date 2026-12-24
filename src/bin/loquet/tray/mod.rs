//! L'icône dans la barre du bureau : un `StatusNotifierItem` et son menu `dbusmenu`.
//!
//! Tout tient dans un seul fil, qui dort tant que rien ne change : ni la barre, ni
//! `loquetd` ne sont interrogés à intervalle régulier. Le temps restant est recalculé
//! quand on ouvre le menu.

mod icon;
mod menu;
pub mod text;

use std::{
    env, io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use dbus::{
    Message,
    arg::{ArgType, PropMap, RefArg, Variant},
    channel::{BusType, Channel, default_reply},
    message::MessageType,
};
use loquet::protocol::{Lasting, OPENINGS_CHANGED_PATH, Request, Status};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::inotify::{self, WatchFlags},
    io::retry_on_intr,
    time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
        timerfd_settime,
    },
};

use crate::{
    apply, describe_scope, fetch_status,
    messages::Messages,
    notify::{Changes, escape_markup, warn},
    share,
    tui::now,
};
use icon::Icon;
use menu::{Action, Entry, Key};

const BUS: &str = "org.freedesktop.DBus";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const ITEM: &str = "org.kde.StatusNotifierItem";
const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU: &str = "com.canonical.dbusmenu";
const MENU_PATH: &str = "/Menu";

/// Le bus répond aussitôt, sauf s'il va mal.
const BUS_TIMEOUT: Duration = Duration::from_secs(10);

const OPENING_TIME: u64 = 2 * 60 * 60;

/// Un terminal qui échoue avant n'a sans doute jamais rien montré.
const TERMINAL_STARTS_WITHIN: Duration = Duration::from_secs(3);

struct Tray {
    bus: Channel,
    /// Le nom sous lequel la barre nous connaît.
    name: String,
    changes: Changes,
    /// Compte la veille, contrairement au délai de `poll`.
    next_end: OwnedFd,
    /// La commande qui ouvre l'interface.
    terminal: Vec<String>,
    messages: &'static Messages,

    /// Le dernier état, ou pourquoi il n'y en a pas.
    status: Result<Status, String>,
    /// L'instant auquel correspondent les temps restants de `status`.
    counted: Duration,
    icon: Icon,
    overlay: &'static str,
    tool_tip: ToolTip,
    menu: Entry,
    revision: u32,
    /// Le rang de chaque entrée est son numéro. Il ne sert jamais à une autre : un clic
    /// sur un menu dépassé ne peut pas viser autre chose que ce qui était affiché.
    ids: Vec<Key>,
}

#[derive(PartialEq)]
struct ToolTip {
    title: String,
    text: String,
}

pub fn run(terminal: Vec<String>, messages: &'static Messages) -> Result<(), String> {
    let mut tray = Tray::new(terminal, messages)?;
    tray.refresh()?;
    tray.join_bar()?;
    loop {
        while let Some(message) = tray.bus.pop_message() {
            tray.receive(&message)?;
        }
        tray.bus.flush();
        tray.wait()?;
    }
}

impl Tray {
    fn new(terminal: Vec<String>, messages: &'static Messages) -> Result<Self, String> {
        let mut bus = Channel::get_private(BusType::Session).map_err(|e| e.to_string())?;
        bus.set_watch_enabled(true);
        let changes =
            watch_service().map_err(|error| format!("{OPENINGS_CHANGED_PATH}: {error}"))?;
        let next_end = timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::CLOEXEC)
            .map_err(|error| error.to_string())?;
        let status = Err(String::new());
        Ok(Self {
            bus,
            name: format!("{ITEM}-{}-1", std::process::id()),
            changes,
            next_end,
            terminal,
            messages,
            counted: now(),
            icon: Icon::of(&status),
            overlay: icon::overlay(&status),
            tool_tip: ToolTip::new(&status, messages),
            menu: Entry::menu(&status, messages),
            status,
            revision: 0,
            ids: vec![Key::Root],
        })
    }

    /// Prend un nom, puis s'inscrit auprès de la barre, maintenant ou dès qu'elle arrive.
    fn join_bar(&self) -> Result<(), String> {
        let request_name =
            Message::call_with_args(BUS, "/", BUS, "RequestName", (&self.name, 4u32));
        let rule = format!(
            "type='signal',sender='{BUS}',interface='{BUS}',member='NameOwnerChanged',arg0='{WATCHER}'"
        );
        let add_match = Message::call_with_args(BUS, "/", BUS, "AddMatch", (rule,));
        for call in [request_name, add_match] {
            let answer = self.bus.send_with_reply_and_block(call, BUS_TIMEOUT);
            answer.map_err(|error| error.to_string())?;
        }
        self.register();
        Ok(())
    }

    /// Sans barre, l'appel échoue sans rien déranger : son arrivée sera signalée.
    fn register(&self) {
        let path = "/StatusNotifierWatcher";
        let method = "RegisterStatusNotifierItem";
        let mut call = Message::call_with_args(WATCHER, path, WATCHER, method, (&self.name,));
        call.set_auto_start(false);
        call.set_no_reply(true);
        self.send(call);
    }

    fn send(&self, message: Message) {
        // N'échoue que sans mémoire.
        let _ = self.bus.send(message);
    }

    fn signal(&self, path: &str, interface: &str, name: &str) -> Message {
        Message::new_signal(path, interface, name).expect("these names are valid")
    }

    /// Attend un message, un changement de Loquet, ou la fin d'une ouverture.
    fn wait(&mut self) -> Result<(), String> {
        // SAFETY : la connexion garde ce descripteur ouvert plus longtemps que cet appel.
        let bus = unsafe { BorrowedFd::borrow_raw(self.bus.watch().fd) };
        let mut waited = [bus, self.changes.0.as_fd(), self.next_end.as_fd()]
            .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN));
        retry_on_intr(|| poll(&mut waited, None)).map_err(|error| error.to_string())?;
        let [message, changed, ended] = waited.map(|fd| !fd.revents().is_empty());
        if message {
            let read = self.bus.read_write(Some(Duration::ZERO));
            read.map_err(|()| "the session bus is gone".to_owned())?;
        }
        if changed || ended {
            self.refresh()?;
        }
        Ok(())
    }

    /// Redemande l'état à `loquetd`, et signale à la barre ce qui a changé.
    fn refresh(&mut self) -> Result<(), String> {
        // Avant de demander : un changement fait entre-temps doit encore se voir.
        self.changes.forget().map_err(|error| error.to_string())?;
        self.status = fetch_status(self.messages);
        self.counted = now();
        self.wake_at_next_end().map_err(|error| error.to_string())?;

        let icon = Icon::of(&self.status);
        if icon != self.icon {
            self.icon = icon;
            self.send(self.signal(ITEM_PATH, ITEM, "NewIcon"));
        }
        let overlay = icon::overlay(&self.status);
        if overlay != self.overlay {
            self.overlay = overlay;
            self.send(self.signal(ITEM_PATH, ITEM, "NewOverlayIcon"));
        }
        let tool_tip = ToolTip::new(&self.status, self.messages);
        if tool_tip != self.tool_tip {
            self.tool_tip = tool_tip;
            self.send(self.signal(ITEM_PATH, ITEM, "NewToolTip"));
        }
        if self.update_menu() {
            let signal = self.signal(MENU_PATH, MENU, "LayoutUpdated");
            self.send(signal.append2(self.revision, 0i32));
        }
        Ok(())
    }

    fn wake_at_next_end(&self) -> io::Result<()> {
        let openings = self.status.iter().flat_map(menu::openings);
        let openings = openings.filter_map(|(_, opening)| opening.seconds_left);
        let shares = self.status.iter().flat_map(|status| &status.shares);
        let next = openings.chain(shares.map(|share| share.seconds_left)).min();
        let once = Itimerspec {
            it_interval: Timespec::default(),
            it_value: Timespec {
                // Les secondes sont arrondies en dessous. Zéro arrête le minuteur.
                tv_sec: next.map_or(0, |seconds| seconds as i64 + 1),
                tv_nsec: 0,
            },
        };
        timerfd_settime(&self.next_end, TimerfdTimerFlags::empty(), &once)?;
        Ok(())
    }

    /// Met le menu à jour, temps restants compris. Vrai s'il a changé.
    fn update_menu(&mut self) -> bool {
        let elapsed = (now() - self.counted).as_secs();
        self.counted += Duration::from_secs(elapsed);
        if let Ok(status) = &mut self.status {
            let openings = status.groups.iter_mut().flat_map(|g| &mut g.openings);
            let openings = openings.filter_map(|opening| opening.seconds_left.as_mut());
            let shares = status.shares.iter_mut();
            for left in openings.chain(shares.map(|share| &mut share.seconds_left)) {
                *left = left.saturating_sub(elapsed);
            }
        }
        let menu = Entry::menu(&self.status, self.messages);
        let has_changed = menu != self.menu;
        if has_changed {
            self.menu = menu;
            self.revision += 1;
        }
        has_changed
    }

    fn receive(&mut self, message: &Message) -> Result<(), String> {
        match message.msg_type() {
            MessageType::MethodCall => {
                let answer = self.answer(message)?;
                if let Some(answer) = answer.or_else(|| default_reply(message))
                    && !message.get_no_reply()
                {
                    self.send(answer);
                }
            }
            MessageType::Signal if message.member().as_deref() == Some("NameOwnerChanged") => {
                let (_, _, owner): (Option<&str>, Option<&str>, Option<&str>) = message.get3();
                if owner.is_some_and(|owner| !owner.is_empty()) {
                    self.register();
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Rien si la méthode est inconnue ou mal appelée. `Activate` l'est exprès : la barre
    /// ouvre alors le menu.
    fn answer(&mut self, call: &Message) -> Result<Option<Message>, String> {
        let Some(method) = call.member() else {
            return Ok(None);
        };
        let done = call.method_return();
        Ok(match &*method {
            "Get" => {
                let (interface, name): (Option<&str>, Option<&str>) = call.get2();
                let mut properties = self.properties(interface.unwrap_or_default());
                let value = name.and_then(|name| properties.remove(name));
                value.map(|value| done.append1(value))
            }
            "GetAll" if call.interface().as_deref() == Some(PROPERTIES) => {
                let interface = call.get1().unwrap_or_default();
                Some(done.append1(self.properties(interface)))
            }
            "AboutToShow" => {
                let has_changed = self.about_to_show()?;
                Some(done.append1(has_changed))
            }
            "AboutToShowGroup" => {
                let ids: Vec<i32> = call.get1().unwrap_or_default();
                let updated = if self.about_to_show()? { ids } else { vec![] };
                Some(done.append2(updated, Vec::<i32>::new()))
            }
            "GetLayout" => {
                self.update_menu();
                let (parent, depth): (Option<i32>, Option<i32>) = call.get2();
                let key = parent.and_then(|id| self.key(id));
                let entry = key.and_then(|key| self.menu.find(&key)).cloned();
                entry.map(|entry| {
                    let layout = self.layout(&entry, depth.unwrap_or(-1));
                    done.append2(self.revision, layout)
                })
            }
            "GetGroupProperties" => {
                let ids: Vec<i32> = call.get1().unwrap_or_default();
                let known = ids.into_iter().filter_map(|id| {
                    let entry = self.menu.find(&self.key(id)?)?;
                    Some((id, entry.properties()))
                });
                Some(done.append1(known.collect::<Vec<_>>()))
            }
            "GetProperty" => {
                let (id, name): (Option<i32>, Option<&str>) = call.get2();
                let key = id.and_then(|id| self.key(id));
                let entry = key.and_then(|key| self.menu.find(&key));
                let mut properties = entry.map(Entry::properties).unwrap_or_default();
                let value = name.and_then(|name| properties.remove(name));
                value.map(|value| done.append1(value))
            }
            "Event" => {
                let (id, event): (Option<i32>, Option<&str>) = call.get2();
                self.event(id, event)?;
                Some(done)
            }
            "EventGroup" => {
                // Lu à la main : décoder le contenu, inutile ici, alourdirait le programme.
                let mut events = call.iter_init();
                let mut events = events.recurse(ArgType::Array);
                while let Some(events) = &mut events
                    && let Some(mut event) = events.recurse(ArgType::Struct)
                {
                    let (id, name): (_, Option<&str>) = (event.read().ok(), event.read().ok());
                    self.event(id, name)?;
                    events.next();
                }
                Some(done.append1(Vec::<i32>::new()))
            }
            _ => None,
        })
    }

    fn properties(&self, interface: &str) -> PropMap {
        fn value(value: impl RefArg + 'static) -> Variant<Box<dyn RefArg>> {
            Variant(Box::new(value))
        }
        let properties = match interface {
            ITEM => vec![
                ("Category", value("SystemServices".to_owned())),
                ("Id", value("loquet".to_owned())),
                ("Title", value("Loquet".to_owned())),
                ("Status", value("Active".to_owned())),
                ("WindowId", value(0i32)),
                ("IconName", value(self.icon.name().to_owned())),
                ("IconThemePath", value(icon_theme_path())),
                ("IconPixmap", value(self.icon.pixmaps())),
                ("OverlayIconName", value(self.overlay.to_owned())),
                (
                    "ToolTip",
                    value((
                        String::new(),
                        Vec::<(i32, i32, Vec<u8>)>::new(),
                        self.tool_tip.title.clone(),
                        self.tool_tip.text.clone(),
                    )),
                ),
                ("ItemIsMenu", value(true)),
                ("Menu", value(dbus::Path::from(MENU_PATH))),
            ],
            MENU => vec![
                ("Version", value(3u32)),
                ("TextDirection", value("ltr".to_owned())),
                ("Status", value("normal".to_owned())),
                ("IconThemePath", value(Vec::<String>::new())),
            ],
            _ => vec![],
        };
        let properties = properties.into_iter();
        properties
            .map(|(name, value)| (name.into(), value))
            .collect()
    }

    /// Vrai si le menu n'est plus celui que la barre connaît.
    fn about_to_show(&mut self) -> Result<bool, String> {
        let before = self.revision;
        if self.status.is_err() {
            // Rien ne dit toujours que `loquetd` répond à nouveau.
            self.refresh()?;
        }
        self.update_menu();
        Ok(self.revision != before)
    }

    fn key(&self, id: i32) -> Option<Key> {
        self.ids.get(usize::try_from(id).ok()?).cloned()
    }

    fn id(&mut self, key: &Key) -> i32 {
        let known = self.ids.iter().position(|other| other == key);
        known.unwrap_or_else(|| {
            self.ids.push(key.clone());
            self.ids.len() - 1
        }) as i32
    }

    /// `depth` : le nombre de niveaux voulus sous cette entrée, tous si négatif.
    fn layout(&mut self, entry: &Entry, depth: i32) -> menu::Layout {
        let mut children: Vec<Variant<Box<dyn RefArg>>> = Vec::new();
        if depth != 0 {
            for child in &entry.children {
                children.push(Variant(Box::new(self.layout(child, depth - 1))));
            }
        }
        (self.id(&entry.key), entry.properties(), children)
    }

    fn event(&mut self, id: Option<i32>, event: Option<&str>) -> Result<(), String> {
        match id.and_then(|id| self.key(id)) {
            Some(Key::Action(action)) if event == Some("clicked") => self.perform(action),
            _ => Ok(()),
        }
    }

    /// Dans un autre fil : un mot de passe peut se faire attendre, et il faut pouvoir
    /// couper pendant ce temps.
    fn perform(&mut self, action: Action) -> Result<(), String> {
        let messages = self.messages;
        let request = match action {
            Action::Open { group } => Request::Open {
                group,
                scope: Default::default(),
                lasting: Lasting::Seconds(OPENING_TIME),
            },
            Action::Close { group, scope } => Request::Close { group, scope },
            Action::StopShare { number } => Request::ShareStop { number },
            Action::Cut => Request::Lockdown,
            Action::Lift => Request::LiftLockdown,
            Action::Tunnel { link: Some(link) } => Request::VpnOn { link },
            Action::Tunnel { link: None } => Request::VpnOff,
            Action::Interface => {
                let terminal = self.terminal.clone();
                thread::spawn(move || open_interface(&terminal, messages));
                return Ok(());
            }
            Action::Retry => {
                self.refresh()?;
                if let Err(explanation) = self.status.clone() {
                    thread::spawn(move || warn(messages.tray.unreachable, &explanation));
                }
                return Ok(());
            }
        };
        thread::spawn(move || {
            if let Err(explanation) = apply(request, messages) {
                warn(messages.tray.refused, &explanation);
            }
        });
        Ok(())
    }
}

impl ToolTip {
    /// Les fins y sont des heures : une durée serait vite fausse, sans que la barre ne
    /// pense à la redemander.
    fn new(status: &Result<Status, String>, messages: &Messages) -> Self {
        let lines = match status {
            Err(explanation) => vec![explanation.clone()],
            Ok(status) => {
                let openings = menu::openings(status).map(|(group, opening)| {
                    let end = match opening.seconds_left {
                        Some(seconds) => messages.tui.until(seconds),
                        None => messages.until_reboot.to_owned(),
                    };
                    let scope = describe_scope(&opening.scope, messages);
                    format!("{}: {scope}, {end}", group.name)
                });
                let shares = status.shares.iter().map(|share| {
                    let with = share::with(&share.with, messages);
                    let end = match share.active {
                        true => messages.tui.until(share.seconds_left),
                        false => messages.tui.cut.to_owned(),
                    };
                    format!("{}: {with}, {end}", share::name(share))
                });
                let permanent = menu::permanent(status, messages);
                let tunnel = menu::tunnel(status, messages);
                openings
                    .chain(shares)
                    .chain(permanent)
                    .chain(tunnel)
                    .collect()
            }
        };
        Self {
            title: menu::title(status, messages),
            text: escape_markup(&lines.join("\n")),
        }
    }
}

/// Signale aussi l'arrêt et le retour du socket de `loquetd`.
fn watch_service() -> io::Result<Changes> {
    let changes = Changes::watch()?;
    let directory = Path::new(OPENINGS_CHANGED_PATH).parent();
    inotify::add_watch(
        &changes.0,
        directory.expect("the path is absolute"),
        // systemd règle les droits du socket une fois qu'il écoute.
        WatchFlags::CREATE | WatchFlags::DELETE | WatchFlags::ATTRIB,
    )?;
    Ok(changes)
}

/// Les icônes installées à côté de ce programme.
fn icon_theme_path() -> String {
    let program = env::current_exe().unwrap_or_default();
    let package = program.ancestors().nth(2).map(Path::to_owned);
    let icons: PathBuf = package.unwrap_or_default().join("share/icons");
    icons.display().to_string()
}

/// Lancé par systemd : le terminal a ainsi l'environnement de la session, et survit à
/// l'arrêt de l'icône.
fn open_interface(terminal: &[String], messages: &Messages) {
    let start = Instant::now();
    let status = Command::new("systemd-run")
        .args(["--user", "--quiet", "--collect", "--wait", "--"])
        .arg("/usr/bin/env")
        .args(terminal)
        .arg(env::current_exe().unwrap_or_else(|_| "loquet".into()))
        .status();
    let has_failed = !status.is_ok_and(|status| status.success());
    if has_failed && start.elapsed() < TERMINAL_STARTS_WITHIN {
        let explanation = messages.tray.check_terminal;
        let explanation = explanation.replace("{}", &terminal.join(" "));
        warn(messages.tray.no_terminal, &explanation);
    }
}
