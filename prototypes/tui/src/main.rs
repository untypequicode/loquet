//! MAQUETTE JETABLE du TUI (#4) : fausses données, aucun accès réel.

mod data;
mod view;

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use data::{Group, Kind, Scope, State};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

pub const PASSWORD: &str = "loquet";
const HOUR: u64 = 3600;
const WARNING: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, PartialEq)]
pub enum Lasting {
    HalfHour,
    TwoHours,
    Free,
    UntilReboot,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Field {
    Member,
    Permission,
    Lasting,
}

pub struct OpenForm {
    pub group: usize,
    pub scope: Scope,
    pub field: Field,
    pub lasting: Lasting,
    pub free: String,
    pub error: Option<String>,
}

#[derive(Clone, Copy)]
pub enum Action {
    Open(usize, Scope, Option<Duration>),
    Lift,
}

pub enum Modal {
    Open(OpenForm),
    Password {
        action: Action,
        input: String,
        error: Option<String>,
    },
    Cut,
    Help,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tone {
    Info,
    Error,
}

pub struct App {
    pub groups: Vec<Group>,
    pub group: usize,
    /// La ligne choisie dans le détail : les membres, puis les autorisations.
    pub row: usize,
    pub in_detail: bool,
    pub modals: Vec<Modal>,
    pub notice: Option<(Tone, String, Instant)>,
    pub cut_since: Option<String>,
    pub now: Instant,
    /// Le temps avancé avec `T`.
    pub skipped: Duration,
    quit: bool,
}

impl App {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            groups: data::groups(now),
            group: 0,
            row: 0,
            in_detail: false,
            modals: Vec::new(),
            notice: None,
            cut_since: None,
            now,
            skipped: Duration::ZERO,
            quit: false,
        }
    }

    pub fn current(&self) -> &Group {
        &self.groups[self.group]
    }

    /// Ce que visent les touches d'ouverture et de fermeture.
    pub fn target(&self) -> Scope {
        let members = self.current().members.len();
        match (self.in_detail, self.row) {
            (false, _) => Scope::ALL,
            (true, row) if row < members => Scope {
                member: Some(row),
                permission: None,
            },
            (true, row) => Scope {
                member: None,
                permission: Some(row - members),
            },
        }
    }

    /// L'heure affichée à cet instant, avec le jour si ce n'est pas aujourd'hui.
    pub fn clock(&self, at: Instant) -> String {
        let zoned = |instant: Instant| {
            jiff::Zoned::now()
                .checked_add(self.skipped + instant.saturating_duration_since(self.now))
                .unwrap_or_else(|_| jiff::Zoned::now())
        };
        let (now, then) = (zoned(self.now), zoned(at));
        if now.date() == then.date() {
            then.strftime("%H:%M").to_string()
        } else {
            then.strftime("%d/%m à %H:%M").to_string()
        }
    }

    /// « jusqu'à 16:32 », « jusqu'au 24/12 à 02:10 » ou « jusqu'au redémarrage ».
    pub fn end(&self, until: Option<Instant>) -> String {
        match until.map(|until| self.clock(until)) {
            None => "jusqu'au redémarrage".to_owned(),
            Some(clock) if clock.contains('/') => format!("jusqu'au {clock}"),
            Some(clock) => format!("jusqu'à {clock}"),
        }
    }

    fn info(&mut self, text: impl Into<String>) {
        self.notice = Some((Tone::Info, text.into(), Instant::now()));
    }

    fn error(&mut self, text: impl Into<String>) {
        self.notice = Some((Tone::Error, text.into(), Instant::now()));
    }

    fn tick(&mut self) {
        self.now = Instant::now() + self.skipped;
        let now = self.now;
        // Une erreur reste jusqu'à Échap ou l'action suivante.
        if let Some((Tone::Info, _, since)) = &self.notice
            && since.elapsed() > Duration::from_secs(12)
        {
            self.notice = None;
        }
        let (mut ended, mut ending) = (Vec::new(), Vec::new());
        for group in &mut self.groups {
            for i in 0..group.openings.len() {
                let Some(until) = group.openings[i].until else {
                    continue;
                };
                let name = format!(
                    "{} ({})",
                    group.name,
                    group.scope_name(group.openings[i].scope)
                );
                if until <= now {
                    ended.push(name);
                } else if until - now <= WARNING && !group.openings[i].warned {
                    group.openings[i].warned = true;
                    ending.push(name);
                }
            }
            group
                .openings
                .retain(|o| o.until.is_none_or(|until| until > now));
        }
        if !ending.is_empty() {
            self.info(format!(
                "Bientôt fermé : {}. Ouvre à nouveau pour prolonger.",
                ending.join(", ")
            ));
        }
        if !ended.is_empty() {
            self.info(format!("Durée écoulée, fermé : {}.", ended.join(", ")));
        }
    }

    fn key(&mut self, key: KeyEvent, tiny: bool) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        // Dans un mot de passe, `!` est un caractère : Ctrl+X reste possible.
        let typing = matches!(self.modals.last(), Some(Modal::Password { .. }));
        if (ctrl && key.code == KeyCode::Char('x')) || (key.code == KeyCode::Char('!') && !typing) {
            self.emergency();
            return;
        }
        if ctrl {
            return;
        }
        // Trop petit pour tout montrer : on ne laisse pas agir à l'aveugle.
        if tiny
            && !matches!(
                self.modals.last(),
                Some(Modal::Cut | Modal::Password { .. })
            )
            && key.code != KeyCode::Char('q')
        {
            return;
        }
        let Some(modal) = self.modals.pop() else {
            self.main_key(key.code);
            return;
        };
        if key.code == KeyCode::Esc {
            return;
        }
        match modal {
            Modal::Help => {}
            Modal::Cut if key.code == KeyCode::Enter => self.cut(),
            Modal::Cut => self.modals.push(Modal::Cut),
            Modal::Password { action, input, .. } => self.password_key(key.code, action, input),
            Modal::Open(form) => self.form_key(key.code, form),
        }
    }

    fn emergency(&mut self) {
        self.notice = None;
        if self.cut_since.is_none() {
            if !matches!(self.modals.last(), Some(Modal::Cut)) {
                self.modals.push(Modal::Cut);
            }
        } else if !matches!(self.modals.last(), Some(Modal::Password { .. })) {
            self.modals.push(Modal::Password {
                action: Action::Lift,
                input: String::new(),
                error: None,
            });
        }
    }

    fn cut(&mut self) {
        self.cut_since = Some(self.clock(self.now));
        self.modals.clear();
        self.notice = None;
        for group in &mut self.groups {
            group.openings.clear();
        }
    }

    fn main_key(&mut self, code: KeyCode) {
        let rows = self.current().members.len() + self.current().permissions.len();
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.modals.push(Modal::Help),
            KeyCode::Char('T') => self.skipped += Duration::from_secs(600),
            KeyCode::Up | KeyCode::Char('k') if self.in_detail => {
                self.row = self.row.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') if self.in_detail => {
                self.row = (self.row + 1).min(rows - 1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.group = self.group.saturating_sub(1);
                self.row = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.group = (self.group + 1).min(self.groups.len() - 1);
                self.row = 0;
            }
            KeyCode::Tab => self.in_detail = !self.in_detail,
            KeyCode::Right | KeyCode::Enter | KeyCode::Char('l') => self.in_detail = true,
            KeyCode::Left | KeyCode::Char('h') => self.in_detail = false,
            KeyCode::Esc if self.notice.is_some() => self.notice = None,
            KeyCode::Esc => self.in_detail = false,
            KeyCode::Char('o') => self.ask_open(),
            KeyCode::Char('f') => self.close(),
            _ => {}
        }
    }

    fn ask_open(&mut self) {
        self.notice = None;
        let (name, kind, closed) = {
            let group = self.current();
            (group.name, group.kind, group.closed)
        };
        if self.cut_since.is_some() {
            self.error("La coupure d'urgence est active. Lève-la d'abord avec « ! ».");
        } else if kind == Kind::Own {
            self.info("Mes PC est toujours ouvert.");
        } else if kind == Kind::Permanent && !closed {
            self.info(format!(
                "Le groupe permanent « {name} » est déjà ouvert, sans limite de durée."
            ));
        } else if kind == Kind::Permanent && self.target() == Scope::ALL {
            let group = &mut self.groups[self.group];
            group.closed = false;
            group.openings.clear();
            self.info(format!("« {name} » est rouvert, sans limite de durée."));
        } else if self.current().link.is_none() {
            self.error(format!(
                "Loquet ne sait pas par quel lien joindre les membres de « {name} ». \
                 Choisis-le avec « loquet group link {name} <lien> ». Rien n'a changé."
            ));
        } else {
            self.modals.push(Modal::Open(OpenForm {
                group: self.group,
                scope: self.target(),
                field: Field::Lasting,
                lasting: Lasting::TwoHours,
                free: String::new(),
                error: None,
            }));
        }
    }

    fn close(&mut self) {
        self.notice = None;
        let scope = self.target();
        let group = &mut self.groups[self.group];
        let what = group.scope_name(scope);
        let name = group.name;
        if group.kind == Kind::Own {
            self.info("Mes PC reste toujours ouvert.");
        } else if self.cut_since.is_some() {
            self.info("Tout est déjà coupé.");
        } else if group.state() == State::Off {
            self.info(format!("« {name} » est déjà fermé."));
        } else if scope == Scope::ALL {
            group.openings.clear();
            group.closed = true;
            let until = if group.kind == Kind::Permanent {
                " Il le reste jusqu'à sa réouverture ou au redémarrage."
            } else {
                ""
            };
            self.info(format!(
                "« {name} » est fermé, connexions en cours comprises.{until}"
            ));
        } else if group.kind == Kind::Permanent && !group.closed
            || group
                .openings
                .iter()
                .any(|o| !scope.contains(&o.scope) && o.scope.overlaps(&scope))
        {
            self.error(format!(
                "{what} : cet accès fait partie d'une ouverture plus large dans « {name} ». \
                 Ferme-la en entier. Rien n'a changé."
            ));
        } else {
            let before = group.openings.len();
            group.openings.retain(|o| !scope.contains(&o.scope));
            if group.openings.len() < before {
                self.info(format!("Fermé : {what}, connexions en cours comprises."));
            } else {
                self.info(format!("Déjà fermé : {what}."));
            }
        }
    }

    fn form_key(&mut self, code: KeyCode, mut form: OpenForm) {
        form.error = None;
        let group = &self.groups[form.group];
        let fields = [Field::Member, Field::Permission, Field::Lasting];
        let at = fields.iter().position(|f| *f == form.field).unwrap_or(0);
        match code {
            KeyCode::Enter => match form.duration(group) {
                Ok(duration) => {
                    let action = Action::Open(form.group, form.scope, duration);
                    if group.is_sensitive(form.scope) {
                        // Échap revient au choix.
                        self.modals.push(Modal::Open(form));
                        self.modals.push(Modal::Password {
                            action,
                            input: String::new(),
                            error: None,
                        });
                    } else {
                        self.perform(action);
                    }
                    return;
                }
                Err(error) => form.error = Some(error),
            },
            KeyCode::Up | KeyCode::BackTab => form.field = fields[at.saturating_sub(1)],
            KeyCode::Down | KeyCode::Tab => form.field = fields[(at + 1).min(2)],
            KeyCode::Left | KeyCode::Right => {
                let forward = code == KeyCode::Right;
                match form.field {
                    Field::Member => cycle(&mut form.scope.member, group.members.len(), forward),
                    Field::Permission => {
                        cycle(&mut form.scope.permission, group.permissions.len(), forward)
                    }
                    Field::Lasting => {
                        let choices = form.choices(group);
                        let at = choices.iter().position(|l| *l == form.lasting).unwrap_or(0);
                        let at = if forward {
                            at + 1
                        } else {
                            at.saturating_sub(1)
                        };
                        form.lasting = choices[at.min(choices.len() - 1)];
                    }
                }
                if !form.choices(group).contains(&form.lasting) {
                    form.lasting = Lasting::TwoHours;
                }
            }
            KeyCode::Backspace if form.lasting == Lasting::Free => {
                form.free.pop();
            }
            KeyCode::Char(c)
                if form.field == Field::Lasting
                    && form.free.len() < 9
                    && (c.is_ascii_digit()
                        || (form.lasting == Lasting::Free && c.is_ascii_alphabetic())) =>
            {
                form.lasting = Lasting::Free;
                form.free.push(c);
            }
            _ => {}
        }
        self.modals.push(Modal::Open(form));
    }

    fn password_key(&mut self, code: KeyCode, action: Action, mut input: String) {
        let mut error = None;
        match code {
            KeyCode::Enter if input == PASSWORD => {
                self.modals.clear();
                self.perform(action);
                return;
            }
            KeyCode::Enter => {
                input.clear();
                error = Some("Mot de passe refusé. Rien n'a changé.".to_owned());
            }
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Char(c) => input.push(c),
            _ => {}
        }
        self.modals.push(Modal::Password {
            action,
            input,
            error,
        });
    }

    fn perform(&mut self, action: Action) {
        match action {
            Action::Open(index, scope, duration) => {
                let until = duration.map(|duration| self.now + duration);
                let end = self.end(until);
                let group = &mut self.groups[index];
                group.open(scope, until);
                let text = format!(
                    "Ouvert : {} ({}), {end}.",
                    group.name,
                    group.scope_name(scope)
                );
                self.info(text);
            }
            Action::Lift => {
                self.cut_since = None;
                for group in &mut self.groups {
                    group.closed = false;
                }
                self.info("Coupure levée. Seuls les groupes permanents sont rouverts.");
            }
        }
    }
}

/// Passe de « tous » au premier choix, puis aux suivants, en boucle.
fn cycle(choice: &mut Option<usize>, len: usize, forward: bool) {
    let at = choice.map_or(0, |i| i + 1);
    let next = (at + if forward { 1 } else { len }) % (len + 1);
    *choice = next.checked_sub(1);
}

impl OpenForm {
    /// Un accès sensible ne peut pas durer jusqu'au redémarrage.
    pub fn choices(&self, group: &Group) -> &'static [Lasting] {
        use Lasting::*;
        if group.is_sensitive(self.scope) {
            &[HalfHour, TwoHours, Free]
        } else {
            &[HalfHour, TwoHours, Free, UntilReboot]
        }
    }

    pub fn duration(&self, group: &Group) -> Result<Option<Duration>, String> {
        let seconds = match self.lasting {
            Lasting::HalfHour => HOUR / 2,
            Lasting::TwoHours => 2 * HOUR,
            Lasting::UntilReboot => return Ok(None),
            Lasting::Free if self.free.is_empty() => {
                return Err("Écris une durée, par exemple 45min ou 1h30.".to_owned());
            }
            Lasting::Free => parse_duration(&self.free).ok_or_else(|| {
                format!(
                    "Durée invalide : « {} ». Exemples : 45min, 1h30.",
                    self.free
                )
            })?,
        };
        if group.is_sensitive(self.scope) && seconds > 8 * HOUR {
            return Err("Un accès sensible s'ouvre pour 8 h au maximum.".to_owned());
        }
        Ok(Some(Duration::from_secs(seconds)))
    }
}

/// Les mêmes écritures que `loquet open --for`.
fn parse_duration(word: &str) -> Option<u64> {
    let (mut total, mut after_hours, mut rest) = (0_u64, false, word);
    while !rest.is_empty() {
        let (number, after) = rest.split_at(
            rest.find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len()),
        );
        let (unit, after) = after.split_at(
            after
                .find(|c: char| c.is_ascii_digit())
                .unwrap_or(after.len()),
        );
        let seconds = match unit {
            "s" => 1,
            "m" | "min" => 60,
            "" if after_hours => 60,
            "h" => HOUR,
            "j" | "d" => 24 * HOUR,
            _ => return None,
        };
        total = total.checked_add(number.parse::<u64>().ok()?.checked_mul(seconds)?)?;
        after_hours = unit == "h";
        rest = after;
    }
    (1..=365 * 24 * HOUR).contains(&total).then_some(total)
}

fn run(terminal: &mut ratatui::DefaultTerminal, stop: &AtomicBool, panic: bool) -> io::Result<()> {
    let mut app = App::new();
    while !app.quit && !stop.load(Ordering::Relaxed) {
        app.tick();
        terminal.draw(|frame| view::draw(frame, &app))?;
        assert!(
            !panic,
            "panique demandée : le terminal doit être rendu en bon état"
        );
        if event::poll(Duration::from_millis(500))?
            && let Event::Key(key) = event::read()?
            && key.kind != KeyEventKind::Release
        {
            app.tick();
            app.key(key, view::is_tiny(terminal.size()?));
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let panic = std::env::args().any(|argument| argument == "--panique");
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGHUP,
    ] {
        signal_hook::flag::register(signal, stop.clone())?;
    }
    // Installe aussi de quoi rendre le terminal si le programme panique.
    let mut terminal = ratatui::try_init()?;
    let result = run(&mut terminal, &stop, panic);
    ratatui::try_restore()?;
    result
}
