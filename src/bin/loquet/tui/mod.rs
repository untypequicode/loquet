//! L'interface dans le terminal. Elle demande tout à `loquetd`, comme les commandes, et
//! ne décide d'aucun accès.

mod app;
mod board;
mod form;
pub mod text;
mod view;

#[cfg(test)]
mod tests;

use std::{
    io::{self, Read, Write},
    mem,
    os::unix::net::UnixStream,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Duration,
};

use loquet::protocol::{OPENINGS_CHANGED_PATH, Request, Response};
use ratatui::{
    DefaultTerminal,
    crossterm::{
        cursor::MoveTo,
        event::{self, DisableBracketedPaste, EnableBracketedPaste, KeyEventKind},
        execute,
        style::Print,
        terminal::{EnterAlternateScreen, enable_raw_mode},
    },
    layout::Size,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    termios::{OptionalActions, QueueSelector, Termios, tcflush, tcgetattr, tcsetattr},
};
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM, SIGWINCH},
    flag,
    low_level::pipe,
};

use crate::{
    agent::Agent, describe_error, exchange, fetch_links, fetch_services, fetch_status,
    messages::Messages, notify::Changes, relay, share,
};
pub use app::now;
use app::{App, Event, Follow};
use board::Known;

pub fn run(messages: &'static Messages) -> Result<(), String> {
    // Avant de prendre l'écran : si `loquetd` ne répond pas, il n'y a rien à montrer.
    let mut app = App::new(fetch_all(messages)?, messages);
    let result = Interface::start(messages).and_then(|mut interface| interface.run(&mut app));
    result.map_err(|error| error.to_string())
}

fn fetch_all(messages: &Messages) -> Result<Known, String> {
    Ok(Known {
        status: fetch_status(messages)?,
        services: fetch_services(messages)?,
        links: fetch_links(messages)?,
        relays: relay::fetch(messages)?,
    })
}

struct Interface {
    screen: Screen,
    signals: Signals,
    events: Receiver<Event>,
    service: Service,
    changes: Changes,
    /// La taille de la fenêtre où le code d'une invitation vient d'être écrit.
    code_shown: Option<Size>,
    has_changed: bool,
    /// Reçoit un octet quand un signal ou une réponse arrive.
    woken: UnixStream,
}

impl Interface {
    fn start(messages: &'static Messages) -> io::Result<Self> {
        let (woken, wake) = UnixStream::pair()?;
        woken.set_nonblocking(true)?;
        // Un réveil de trop ne doit jamais bloquer.
        wake.set_nonblocking(true)?;
        let (sender, events) = mpsc::channel();
        Ok(Self {
            signals: Signals::catch(&wake)?,
            service: Service {
                sender,
                wake: Arc::new(wake),
                messages,
            },
            events,
            changes: Changes::watch().map_err(|error| {
                io::Error::new(error.kind(), format!("{OPENINGS_CHANGED_PATH}: {error}"))
            })?,
            code_shown: None,
            has_changed: false,
            woken,
            screen: Screen::take()?,
        })
    }

    fn run(&mut self, app: &mut App) -> io::Result<()> {
        // Un changement a pu précéder la surveillance.
        app.needs_refresh();
        loop {
            app.tick();
            self.handle_events(app)?;
            if app.quit || self.signals.quit() || self.signals.interrupted() {
                return Ok(());
            }
            if let Some(job) = app.needs_terminal.take() {
                self.ask_in_terminal(app, job)?;
                continue;
            }
            let terminal = &mut self.screen.terminal;
            terminal.draw(|frame| view::draw(frame, app))?;
            self.write_code(app)?;
            self.wait(Some(app.next_tick()))?;
            // Même sans touche : crossterm perd celle qui suit un changement de taille qu'il
            // n'a pas encore lu.
            while event::poll(Duration::ZERO)? {
                let event = event::read()?;
                let is_tiny = view::is_tiny(self.screen.terminal.size()?);
                app.tick();
                match event {
                    event::Event::Key(key) if key.kind != KeyEventKind::Release => {
                        app.key(key, is_tiny);
                    }
                    event::Event::Paste(text) if !is_tiny => app.paste(&text),
                    _ => {}
                }
            }
        }
    }

    /// Réécrit le code d'une invitation, déjà dessiné au même endroit, en une seule ligne que le
    /// terminal coupe lui-même : la souris le copie alors sans retour à la ligne au milieu.
    fn write_code(&mut self, app: &App) -> io::Result<()> {
        let size = self.screen.terminal.size()?;
        let Some(code) = view::shown_code(app, size) else {
            self.code_shown = None;
            return Ok(());
        };
        // Une seule fois : réécrire effacerait la sélection en cours.
        if self.code_shown.replace(size) == Some(size) {
            return Ok(());
        }
        execute!(io::stdout(), MoveTo(0, view::CODE_ROW), Print(code))
    }

    /// Prend les réponses arrivées, et envoie les demandes qui attendent.
    fn handle_events(&mut self, app: &mut App) -> io::Result<()> {
        while let Ok(event) = self.events.try_recv() {
            app.handle(event);
        }
        if mem::take(&mut self.has_changed) {
            self.changes.forget()?;
            app.needs_refresh();
        }
        for (job, request) in app.outbox.drain(..) {
            self.service.change(job, request);
        }
        for follow in app.follows.drain(..) {
            self.service.follow(follow);
        }
        if let Some((id, request)) = app.starts_preview() {
            self.service.preview(id, request);
        }
        if app.starts_refresh() {
            self.service.refresh();
        }
        Ok(())
    }

    /// Attend une touche, un signal, une réponse, un changement, ou ce délai. Sans délai,
    /// les touches sont pour un autre programme.
    fn wait(&mut self, delay: Option<Duration>) -> io::Result<()> {
        let stdin = io::stdin();
        let mut waited = vec![
            PollFd::new(&self.woken, PollFlags::IN),
            PollFd::new(&self.changes.0, PollFlags::IN),
        ];
        if delay.is_some() {
            waited.push(PollFd::new(&stdin, PollFlags::IN));
        }
        let timeout = delay.map(|delay| Timespec {
            tv_sec: delay.as_secs() as i64,
            tv_nsec: delay.subsec_nanos().into(),
        });
        match poll(&mut waited, timeout.as_ref()) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
        self.has_changed = !waited[1].revents().is_empty();
        let keys = waited.get(2).map_or(PollFlags::empty(), PollFd::revents);
        while matches!(self.woken.read(&mut [0; 64]), Ok(1..)) {}
        if keys.intersects(PollFlags::HUP | PollFlags::ERR) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    /// Sans agent graphique, par exemple en SSH : rend l'écran le temps que `pkttyagent`
    /// demande le mot de passe.
    fn ask_in_terminal(&mut self, app: &mut App, job: u64) -> io::Result<()> {
        self.screen.leave()?;
        println!("{}", app.texts().password_here);
        let agent = Agent::start();
        app.retry_in_terminal(job);
        loop {
            self.handle_events(app)?;
            if !app.is_running(job) || self.signals.quit() {
                break;
            }
            // Ctrl+C touche tout le terminal : ici, il ne vise que la question.
            if self.signals.interrupted() {
                app.cancel_password();
            }
            self.wait(None)?;
        }
        drop(agent);
        // Une question abandonnée laisse sa ligne en suspens.
        println!();
        self.screen.enter()
    }
}

/// Le terminal, rendu comme il était quoi qu'il arrive.
struct Screen {
    terminal: DefaultTerminal,
    before: Termios,
}

impl Screen {
    fn take() -> io::Result<Self> {
        let before = tcgetattr(io::stdin())?;
        // Rend aussi le terminal si le programme panique.
        let terminal = ratatui::try_init().inspect_err(|_| {
            let _ = ratatui::try_restore();
        })?;
        let screen = Self { terminal, before };
        // Un texte collé arrive entier : ses lettres ne sont pas prises pour des touches.
        execute!(io::stdout(), EnableBracketedPaste)?;
        Ok(screen)
    }

    fn leave(&mut self) -> io::Result<()> {
        execute!(io::stdout(), DisableBracketedPaste)?;
        ratatui::try_restore()?;
        self.terminal.show_cursor()
    }

    fn enter(&mut self) -> io::Result<()> {
        // `pkttyagent`, arrêté pendant sa question, laisse le terminal sans écho.
        tcsetattr(io::stdin(), OptionalActions::Now, &self.before)?;
        enable_raw_mode()?;
        // La fin d'un mot de passe ne doit pas être prise pour des raccourcis.
        tcflush(io::stdin(), QueueSelector::IFlush)?;
        execute!(io::stdout(), EnterAlternateScreen, EnableBracketedPaste)?;
        self.terminal.clear()
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableBracketedPaste);
        // Après une panique, c'est déjà fait : recommencer effacerait son message.
        if !thread::panicking() {
            let _ = ratatui::try_restore();
        }
        let _ = tcsetattr(io::stdin(), OptionalActions::Now, &self.before);
    }
}

struct Signals {
    quit: Arc<AtomicBool>,
    interrupt: Arc<AtomicBool>,
}

impl Signals {
    fn catch(wake: &UnixStream) -> io::Result<Self> {
        let signals = Self {
            quit: Arc::default(),
            interrupt: Arc::default(),
        };
        // Le réveil vient après la note : la boucle la trouve toujours.
        flag::register(SIGTERM, Arc::clone(&signals.quit))?;
        flag::register(SIGHUP, Arc::clone(&signals.quit))?;
        flag::register(SIGINT, Arc::clone(&signals.interrupt))?;
        for signal in [SIGTERM, SIGHUP, SIGINT, SIGWINCH] {
            pipe::register(signal, wake.try_clone()?)?;
        }
        Ok(signals)
    }

    fn quit(&self) -> bool {
        self.quit.load(Ordering::SeqCst)
    }

    fn interrupted(&self) -> bool {
        self.interrupt.swap(false, Ordering::SeqCst)
    }
}

/// Parle à `loquetd` sans bloquer l'interface : couper doit marcher même pendant qu'un
/// mot de passe est demandé.
#[derive(Clone)]
struct Service {
    sender: Sender<Event>,
    wake: Arc<UnixStream>,
    messages: &'static Messages,
}

impl Service {
    fn refresh(&self) {
        let service = self.clone();
        thread::spawn(move || service.tell(Event::Status(fetch_all(service.messages))));
    }

    fn preview(&self, id: u64, request: Request) {
        let service = self.clone();
        thread::spawn(move || {
            let response = service.explain(exchange(&request, |_, _| ()));
            service.tell(Event::Preview(id, response));
        });
    }

    fn change(&self, job: u64, request: Arc<Request>) {
        let service = self.clone();
        thread::spawn(move || {
            // Un partage commence par un serveur, qui fait lui-même sa demande à `loquetd`.
            if let Request::Share {
                with,
                path,
                seconds,
                ..
            } = &*request
            {
                let response = share::launch(with, path, *seconds, service.messages);
                service.tell(Event::Answer(job, response));
                return;
            }
            let response = exchange(&request, |_, stream| {
                if let Ok(stream) = stream.try_clone() {
                    service.tell(Event::PasswordAsked(job, stream));
                }
            });
            service.tell(Event::Answer(job, service.explain(response)));
        });
    }

    /// Attend un relais, jusqu'à une minute.
    fn follow(&self, follow: Follow) {
        let service = self.clone();
        thread::spawn(move || {
            let Follow {
                id,
                ticket,
                awaited,
                stop,
            } = follow;
            let progress = relay::follow(&ticket, &awaited, &stop, service.messages);
            service.tell(Event::Relay(id, progress));
        });
    }

    fn explain(&self, response: io::Result<Response>) -> Result<Response, String> {
        response.map_err(|error| describe_error(&error, self.messages))
    }

    fn tell(&self, event: Event) {
        // Si l'interface est déjà fermée, il n'y a plus personne à prévenir.
        let _ = self.sender.send(event);
        let _ = (&*self.wake).write(&[0]);
    }
}
