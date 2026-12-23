//! Ce que l'interface sait et ce que font les touches, sans terminal ni socket.

use std::{net::Shutdown, os::unix::net::UnixStream, sync::Arc, time::Duration};

use loquet::protocol::{Lasting, Refusal, Request, Response, Scope, Status};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rustix::time::{ClockId, clock_gettime};

use super::{
    board::{Board, Entry, scope_name},
    text::{Texts, fill},
};
use crate::{Messages, args};

const HALF_HOUR: u64 = 30 * 60;
const TWO_HOURS: u64 = 2 * 60 * 60;

/// Quand `loquetd` ne répond pas. Le reste du temps, il signale chaque changement :
/// l'interroger régulièrement l'empêcherait de s'arrêter.
const RETRY: Duration = Duration::from_secs(60);

/// Une touche rafraîchit un état plus vieux que cela, au cas où le système vient
/// d'être reconstruit avec d'autres groupes.
const FRESH_FOR: Duration = Duration::from_secs(5);

/// Une réussite s'efface seule. Une erreur reste jusqu'à Échap ou l'action suivante.
const INFO_LASTS: Duration = Duration::from_secs(12);

pub struct App {
    pub messages: &'static Messages,
    pub board: Board,
    /// La place du groupe choisi.
    pub entry: usize,
    /// La ligne choisie dans le détail.
    pub row: usize,
    pub in_detail: bool,
    pub modals: Vec<Modal>,
    pub notice: Option<Notice>,
    /// Pourquoi l'état affiché n'est peut-être plus le bon.
    pub outdated: Option<String>,
    jobs: Vec<Job>,
    last_job: u64,
    /// Ce qu'il faut envoyer à `loquetd`.
    pub outbox: Vec<(u64, Arc<Request>)>,
    /// Le travail qui a besoin du terminal pour demander le mot de passe.
    pub needs_terminal: Option<u64>,
    refresh: Refresh,
    /// Jusqu'où le temps restant est décompté.
    counted: Duration,
    pub quit: bool,
}

#[derive(Default)]
struct Refresh {
    running: bool,
    /// L'état a changé depuis la dernière demande.
    needed: bool,
    last: Duration,
}

pub struct Notice {
    pub is_error: bool,
    pub text: String,
    since: Duration,
}

pub enum Modal {
    Open(OpenForm),
    Cut,
    Help,
}

/// Une demande de changement en cours.
struct Job {
    id: u64,
    request: Arc<Request>,
    purpose: Purpose,
    /// Pour abandonner pendant que le mot de passe est demandé.
    password: Option<UnixStream>,
    in_terminal: bool,
    cancelled: bool,
}

pub enum Purpose {
    Open(OpenForm),
    Reopen(String),
    Close {
        group: String,
        what: String,
        stays_closed: bool,
    },
    Cut,
    Lift,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Field {
    Member,
    Permission,
    Time,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Time {
    HalfHour,
    TwoHours,
    Free,
    UntilReboot,
}

pub struct OpenForm {
    /// L'ouverture à prolonger, au lieu d'en créer une.
    pub extends: Option<u64>,
    pub group: String,
    pub scope: Scope,
    pub field: Field,
    pub time: Time,
    pub free: String,
    pub error: Option<String>,
}

/// Ce que `loquetd` a répondu, ou où en est une demande.
pub enum Event {
    Status(Result<Status, String>),
    PasswordAsked(u64, UnixStream),
    Answer(u64, Result<Response, String>),
}

/// Le temps depuis le démarrage, veille comprise.
fn now() -> Duration {
    let time = clock_gettime(ClockId::Boottime);
    Duration::new(time.tv_sec.unsigned_abs(), time.tv_nsec as u32)
}

impl App {
    pub fn new(status: Status, messages: &'static Messages) -> Self {
        Self {
            messages,
            board: Board::new(status, messages),
            entry: 0,
            row: 0,
            in_detail: false,
            modals: Vec::new(),
            notice: None,
            outdated: None,
            jobs: Vec::new(),
            last_job: 0,
            outbox: Vec::new(),
            needs_terminal: None,
            refresh: Refresh {
                last: now(),
                ..Refresh::default()
            },
            counted: now(),
            quit: false,
        }
    }

    pub fn texts(&self) -> &'static Texts {
        &self.messages.tui
    }

    pub fn current(&self) -> Option<&Entry> {
        self.board.entries.get(self.entry)
    }

    /// Le groupe de ce nom. Mes PC n'en est pas un pour `loquetd`.
    pub fn entry_named(&self, name: &str) -> Option<&Entry> {
        let mut entries = self.board.entries.iter();
        entries.find(|entry| !entry.is_own && entry.group.name == name)
    }

    /// Ce que visent les touches d'ouverture et de fermeture.
    pub fn target(&self) -> Scope {
        match self.current() {
            Some(entry) if self.in_detail => entry.scope_at(self.row),
            _ => Scope::default(),
        }
    }

    /// L'heure dans ce nombre de secondes, avec le jour si ce n'est pas aujourd'hui.
    pub fn until(&self, seconds: u64) -> String {
        let texts = self.texts();
        let now = jiff::ZonedDateTime::now();
        let then = now.saturating_add(jiff::SignedDuration::from_secs(seconds as i64));
        if now.date() == then.date() {
            fill(texts.until, &[&then.strftime("%H:%M").to_string()])
        } else {
            fill(texts.until_day, &[&then.strftime(texts.day).to_string()])
        }
    }

    /// La fin que donnerait cette fenêtre, si la durée écrite est valide.
    pub fn end(&self, form: &OpenForm) -> Option<String> {
        let entry = self.entry_named(&form.group);
        let extended = entry.and_then(|entry| entry.opening(form.extends?)?.seconds_left);
        match form.lasting().ok()? {
            Lasting::Seconds(seconds) => Some(self.until(extended.unwrap_or(0) + seconds)),
            _ => Some(self.messages.until_reboot.to_owned()),
        }
    }

    // ---- Le temps qui passe

    /// Décompte le temps passé, et demande l'état quand il le faut.
    pub fn tick(&mut self) {
        let now = now();
        let seconds = (now - self.counted).as_secs();
        self.counted += Duration::from_secs(seconds);
        if self.board.elapse(seconds) {
            self.refresh.needed = true;
        }
        if let Some(notice) = &self.notice
            && !notice.is_error
            && now - notice.since >= INFO_LASTS
        {
            self.notice = None;
        }
    }

    /// Le temps avant que l'écran ne change tout seul.
    pub fn next_tick(&self) -> Duration {
        let now = now();
        let next_second = (self.counted + Duration::from_secs(1)).saturating_sub(now);
        if self.board.is_counting() {
            return next_second;
        }
        // Pour l'horloge en haut de l'écran.
        let next_minute = 60 - jiff::ZonedDateTime::now().second().clamp(0, 59) as u64;
        let retry = self.outdated.as_ref();
        let retry = retry.map(|_| (self.refresh.last + RETRY).saturating_sub(now));
        let notice = self.notice.as_ref().filter(|notice| !notice.is_error);
        let fades = notice.map(|notice| (notice.since + INFO_LASTS).saturating_sub(now));
        Duration::from_secs(next_minute)
            .min(retry.unwrap_or(Duration::MAX))
            .min(fades.unwrap_or(Duration::MAX))
            // Jamais tout à fait nul : sinon la boucle tournerait à vide.
            .max(Duration::from_millis(10))
    }

    pub fn needs_refresh(&mut self) {
        self.refresh.needed = true;
    }

    /// Vrai si l'état est à redemander maintenant. Une seule demande à la fois : les
    /// réponses arrivent ainsi toujours dans l'ordre.
    pub fn starts_refresh(&mut self) -> bool {
        let refresh = &mut self.refresh;
        let now = now();
        let retries = self.outdated.is_some() && now - refresh.last >= RETRY;
        if refresh.running || !(refresh.needed || retries) {
            return false;
        }
        *refresh = Refresh {
            running: true,
            needed: false,
            last: now,
        };
        true
    }

    // ---- Ce que répond `loquetd`

    pub fn handle(&mut self, event: Event) {
        match event {
            Event::Status(result) => self.show_status(result),
            Event::PasswordAsked(id, stream) => {
                if let Some(job) = self.jobs.iter_mut().find(|job| job.id == id) {
                    if job.cancelled {
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                    job.password = Some(stream);
                }
            }
            Event::Answer(id, result) => self.finish(id, result),
        }
    }

    fn show_status(&mut self, result: Result<Status, String>) {
        self.refresh.running = false;
        // Quelque chose a changé entre-temps : une autre demande va suivre.
        if self.refresh.needed {
            return;
        }
        let status = match result {
            Ok(status) => status,
            Err(explanation) => {
                self.outdated = Some(explanation);
                return;
            }
        };
        self.outdated = None;
        let identity = |entry: &Entry| {
            (
                entry.is_own,
                entry.group.permanent,
                entry.group.name.clone(),
            )
        };
        let chosen = self.current().map(identity);
        let target = self.target();
        self.board = Board::new(status, self.messages);
        self.counted = now();

        // Le choix reste sur la même chose, même si la liste a changé.
        let entries = &self.board.entries;
        let same = entries.iter().position(|e| Some(identity(e)) == chosen);
        self.entry = same.unwrap_or(self.entry.min(entries.len().saturating_sub(1)));
        let rows = self.current().map_or(0, Entry::rows);
        self.in_detail &= rows > 0 && same.is_some();
        self.row = match self.current() {
            Some(entry) if self.in_detail => (0..rows)
                .find(|row| entry.scope_at(*row) == target)
                .unwrap_or_else(|| self.row.min(rows - 1)),
            _ => 0,
        };
        let groups: Vec<&str> = self
            .board
            .entries
            .iter()
            .map(|entry| entry.group.name.as_str())
            .collect();
        self.modals.retain(|modal| match modal {
            Modal::Open(form) => groups.contains(&form.group.as_str()),
            _ => true,
        });
    }

    fn finish(&mut self, id: u64, result: Result<Response, String>) {
        let Some(index) = self.jobs.iter().position(|job| job.id == id) else {
            return;
        };
        if let Ok(Response::Refused(Refusal::NoAgent)) = result
            && !self.jobs[index].in_terminal
            && !self.jobs[index].cancelled
        {
            self.needs_terminal = Some(id);
            return;
        }
        let job = self.jobs.remove(index);
        self.refresh.needed = true;
        match result {
            Ok(Response::Changed { .. }) => self.succeed(job.purpose),
            Ok(Response::LockedDown { not_saved }) => {
                self.board.cut();
                if let Some(error) = not_saved {
                    self.error(fill(self.messages.lockdown_not_saved, &[&error]));
                }
            }
            Ok(Response::Refused(Refusal::NotAuthorized | Refusal::NoAgent)) | Err(_)
                if job.cancelled =>
            {
                self.info(self.texts().password_cancelled);
            }
            Ok(Response::Refused(refusal)) => {
                let explanation = self.messages.refusal(&refusal);
                match (refusal, job.purpose) {
                    // Pour corriger la durée sans tout refaire.
                    (Refusal::SensitiveTooLong(_), Purpose::Open(form))
                        if self.modals.is_empty() =>
                    {
                        self.modals.push(Modal::Open(OpenForm {
                            error: Some(explanation),
                            ..form
                        }));
                    }
                    _ => self.error(explanation),
                }
            }
            // Le pire à taire : le propriétaire croirait que tout est coupé.
            Err(explanation) if matches!(job.purpose, Purpose::Cut) => {
                self.error(fill(self.messages.lockdown_failed, &[&explanation]));
            }
            Err(explanation) => self.error(explanation),
            Ok(_) => self.error(self.messages.version_mismatch),
        }
    }

    fn succeed(&mut self, purpose: Purpose) {
        let texts = self.texts();
        match purpose {
            Purpose::Open(form) => {
                let end = self.end(&form).unwrap_or_default();
                let what = scope_name(&form.scope, self.messages);
                let done = if form.extends.is_some() {
                    texts.extended
                } else {
                    texts.opened
                };
                self.info(fill(done, &[&form.group, &what, &end]));
            }
            Purpose::Reopen(group) => self.info(fill(texts.reopened, &[&group])),
            Purpose::Close {
                group,
                what,
                stays_closed,
            } => {
                let mut text = fill(texts.closed, &[&group, &what]);
                if stays_closed {
                    text += texts.stays_closed;
                }
                self.info(text);
            }
            Purpose::Cut => {}
            Purpose::Lift => self.info(texts.lifted),
        }
    }

    // ---- Les demandes

    fn start(&mut self, request: Request, purpose: Purpose) {
        self.last_job += 1;
        let job = Job {
            id: self.last_job,
            request: Arc::new(request),
            purpose,
            password: None,
            in_terminal: false,
            cancelled: false,
        };
        self.outbox.push((job.id, Arc::clone(&job.request)));
        self.jobs.push(job);
    }

    /// Refait la demande, maintenant que le terminal peut servir au mot de passe.
    pub fn retry_in_terminal(&mut self, id: u64) {
        if let Some(job) = self.jobs.iter_mut().find(|job| job.id == id) {
            job.in_terminal = true;
            job.password = None;
            self.outbox.push((id, Arc::clone(&job.request)));
        }
    }

    pub fn is_running(&self, id: u64) -> bool {
        self.jobs.iter().any(|job| job.id == id)
    }

    /// Le mot de passe demandé en ce moment par une autre fenêtre.
    pub fn password_wait(&self) -> Option<&Purpose> {
        self.jobs
            .iter()
            .find(|job| job.password.is_some() && !job.cancelled)
            .map(|job| &job.purpose)
    }

    /// Abandonne ce qui attend, ou pourrait attendre, un mot de passe.
    pub fn cancel_password(&mut self) {
        for job in &mut self.jobs {
            if matches!(job.purpose, Purpose::Close { .. } | Purpose::Cut) {
                continue;
            }
            job.cancelled = true;
            if let Some(stream) = &job.password {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }

    /// Une seule question à la fois. Vrai s'il y en a déjà une, et le dit.
    fn is_asking_already(&mut self) -> bool {
        let asking = self.jobs.iter().any(|job| {
            !job.cancelled && !matches!(job.purpose, Purpose::Close { .. } | Purpose::Cut)
        });
        if asking {
            self.info(self.texts().password_already_asked);
        }
        asking
    }

    fn info(&mut self, text: impl Into<String>) {
        self.notify(false, text.into());
    }

    fn error(&mut self, text: impl Into<String>) {
        self.notify(true, text.into());
    }

    fn notify(&mut self, is_error: bool, text: String) {
        self.notice = Some(Notice {
            is_error,
            text,
            since: now(),
        });
    }

    // ---- Les touches

    /// `is_tiny` : l'écran ne montre que la coupure. On ne laisse pas agir à l'aveugle.
    pub fn key(&mut self, key: KeyEvent, is_tiny: bool) {
        if !self.refresh.running && now() - self.refresh.last >= FRESH_FOR {
            self.refresh.needed = true;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit |= key.code == KeyCode::Char('c');
            return;
        }
        if key.code == KeyCode::Char('!') {
            self.emergency();
            return;
        }
        if is_tiny && !matches!(self.modals.last(), Some(Modal::Cut)) {
            match key.code {
                KeyCode::Char('q') => self.quit = true,
                KeyCode::Esc => self.cancel_password(),
                _ => {}
            }
            return;
        }
        match self.modals.pop() {
            None => self.main_key(key.code),
            Some(_) if key.code == KeyCode::Esc => {}
            Some(Modal::Help) => {}
            Some(Modal::Cut) if key.code == KeyCode::Enter => {
                self.modals.clear();
                // Son ouverture serait refusée de toute façon.
                self.cancel_password();
                self.start(Request::Lockdown, Purpose::Cut);
            }
            Some(Modal::Cut) => self.modals.push(Modal::Cut),
            Some(Modal::Open(form)) => self.form_key(key.code, form),
        }
    }

    fn emergency(&mut self) {
        self.notice = None;
        if self.board.lockdown {
            if !self.is_asking_already() {
                self.start(Request::LiftLockdown, Purpose::Lift);
            }
        } else if !matches!(self.modals.last(), Some(Modal::Cut)) {
            self.modals.push(Modal::Cut);
        }
    }

    fn main_key(&mut self, code: KeyCode) {
        let rows = self.current().map_or(0, Entry::rows);
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.modals.push(Modal::Help),
            KeyCode::Up | KeyCode::Char('k') if self.in_detail => {
                self.row = self.row.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') if self.in_detail => {
                self.row = (self.row + 1).min(rows.saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => self.choose(self.entry.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => self.choose(self.entry + 1),
            KeyCode::Tab => self.in_detail = !self.in_detail && rows > 0,
            KeyCode::Right | KeyCode::Enter | KeyCode::Char('l') => self.in_detail = rows > 0,
            KeyCode::Left | KeyCode::Char('h') => self.in_detail = false,
            KeyCode::Esc if self.password_wait().is_some() => self.cancel_password(),
            KeyCode::Esc if self.notice.is_some() => self.notice = None,
            KeyCode::Esc => self.in_detail = false,
            KeyCode::Char('o') => self.ask_open(),
            KeyCode::Char('f') => self.close(),
            _ => {}
        }
    }

    fn choose(&mut self, entry: usize) {
        self.entry = entry.min(self.board.entries.len().saturating_sub(1));
        self.row = 0;
    }

    fn ask_open(&mut self) {
        self.notice = None;
        let scope = self.target();
        let Some(entry) = self.current() else {
            return;
        };
        let group = entry.group.name.clone();
        if entry.is_own {
            self.info(self.texts().own_always_open);
        } else if self.board.lockdown {
            self.error(self.texts().lift_first);
        } else if entry.always_open {
            self.info(fill(self.messages.always_open, &[&group]));
        } else if entry.group.permanent && scope == Scope::default() {
            if !self.is_asking_already() {
                let request = Request::Open {
                    group: group.clone(),
                    scope,
                    lasting: Lasting::Default,
                };
                self.start(request, Purpose::Reopen(group));
            }
        } else if entry.group.link.is_none() {
            self.error(self.messages.refusal(&Refusal::NoLink(group)));
        } else {
            let extends = entry.extendable(&scope).map(|opening| opening.id);
            self.modals.push(Modal::Open(OpenForm {
                time: if extends.is_some() {
                    Time::HalfHour
                } else {
                    Time::TwoHours
                },
                extends,
                group,
                scope,
                field: Field::Time,
                free: String::new(),
                error: None,
            }));
        }
    }

    /// Toujours demandé à `loquetd`, même si le groupe semble déjà fermé : l'état
    /// affiché peut dater.
    fn close(&mut self) {
        self.notice = None;
        let scope = self.target();
        let Some(entry) = self.current() else {
            return;
        };
        if entry.is_own {
            self.info(self.texts().own_always_open);
            return;
        }
        if self.board.lockdown {
            self.info(self.texts().already_cut);
            return;
        }
        let group = entry.group.name.clone();
        let purpose = Purpose::Close {
            what: scope_name(&scope, self.messages),
            stays_closed: entry.group.permanent && scope == Scope::default(),
            group: group.clone(),
        };
        self.start(Request::Close { group, scope }, purpose);
    }

    fn form_key(&mut self, code: KeyCode, mut form: OpenForm) {
        let Some(entry) = self.entry_named(&form.group) else {
            return;
        };
        form.error = None;
        let fields = [Field::Member, Field::Permission, Field::Time];
        let at = fields.iter().position(|f| *f == form.field).unwrap_or(0);
        match code {
            KeyCode::Enter => match form.lasting() {
                Ok(lasting) => {
                    if self.is_asking_already() {
                        self.modals.push(Modal::Open(form));
                        return;
                    }
                    let (group, scope) = (form.group.clone(), form.scope.clone());
                    let request = match (form.extends, lasting) {
                        (Some(id), Lasting::Seconds(seconds)) => Request::Extend {
                            group,
                            scope,
                            seconds,
                            opening: Some(id),
                        },
                        _ => Request::Open {
                            group,
                            scope,
                            lasting,
                        },
                    };
                    self.start(request, Purpose::Open(form));
                    return;
                }
                Err(Some(error)) => form.error = self.messages.usage_error(&error),
                Err(None) => form.error = Some(self.texts().free_empty.to_owned()),
            },
            // On ne prolonge que ce qui est ouvert, tel quel.
            KeyCode::Up | KeyCode::BackTab | KeyCode::Down | KeyCode::Tab
                if form.extends.is_some() => {}
            KeyCode::Up | KeyCode::BackTab => form.field = fields[at.saturating_sub(1)],
            KeyCode::Down | KeyCode::Tab => form.field = fields[(at + 1).min(2)],
            KeyCode::Left | KeyCode::Right => form.change(entry, code == KeyCode::Right),
            KeyCode::Backspace if form.time == Time::Free => {
                form.free.pop();
            }
            // Un chiffre suffit pour passer à la durée libre.
            KeyCode::Char(c)
                if form.field == Field::Time
                    && form.free.len() < 9
                    && (c.is_ascii_digit()
                        || (form.time == Time::Free && c.is_ascii_alphabetic())) =>
            {
                form.time = Time::Free;
                form.free.push(c);
            }
            _ => {}
        }
        self.modals.push(Modal::Open(form));
    }
}

impl OpenForm {
    /// `loquetd` refuse d'ouvrir un accès sensible jusqu'au redémarrage : on ne le
    /// propose pas.
    pub fn times(&self, entry: &Entry) -> &'static [Time] {
        use Time::*;
        if self.extends.is_none() && entry.sensitive(&self.scope).is_empty() {
            &[HalfHour, TwoHours, Free, UntilReboot]
        } else {
            &[HalfHour, TwoHours, Free]
        }
    }

    /// Sans explication, la durée libre est vide.
    pub fn lasting(&self) -> Result<Lasting, Option<args::UsageError>> {
        match self.time {
            Time::HalfHour => Ok(Lasting::Seconds(HALF_HOUR)),
            Time::TwoHours => Ok(Lasting::Seconds(TWO_HOURS)),
            Time::UntilReboot => Ok(Lasting::UntilReboot),
            Time::Free if self.free.is_empty() => Err(None),
            Time::Free => args::duration(self.free.clone())
                .map(Lasting::Seconds)
                .map_err(Some),
        }
    }

    /// Passe au choix suivant ou précédent de la ligne active.
    fn change(&mut self, entry: &Entry, forward: bool) {
        match self.field {
            Field::Member => {
                let members = entry.group.members.iter();
                let names = members.map(|member| Some(member.name.clone()));
                self.scope.member = cycle(names, &self.scope.member, forward);
            }
            Field::Permission => {
                let choices = entry.choices(self.scope.member.as_deref()).into_iter();
                let reaches = choices.map(|choice| choice.scope.permission.clone());
                self.scope.permission = cycle(reaches, &self.scope.permission, forward);
            }
            Field::Time => {
                let times = self.times(entry);
                let at = times.iter().position(|t| *t == self.time).unwrap_or(0);
                let at = if forward {
                    at + 1
                } else {
                    at.saturating_sub(1)
                };
                self.time = times[at.min(times.len() - 1)];
            }
        }
        // L'autorisation d'un autre membre, ou une durée qui n'est plus permise.
        let choices = entry.choices(self.scope.member.as_deref());
        if !choices
            .iter()
            .any(|choice| choice.scope.permission == self.scope.permission)
        {
            self.scope.permission = None;
        }
        if !self.times(entry).contains(&self.time) {
            self.time = Time::TwoHours;
        }
    }
}

/// Passe de « tous » au premier choix, puis aux suivants, en boucle.
fn cycle<T: Clone + PartialEq>(
    choices: impl Iterator<Item = Option<T>>,
    current: &Option<T>,
    forward: bool,
) -> Option<T> {
    let choices: Vec<Option<T>> = std::iter::once(None).chain(choices).collect();
    let at = choices.iter().position(|c| c == current).unwrap_or(0);
    let step = if forward { 1 } else { choices.len() - 1 };
    choices[(at + step) % choices.len()].clone()
}
