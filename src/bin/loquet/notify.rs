//! Prévient avant la fin d'une ouverture et propose de la prolonger.
//!
//! systemd le lance quand les ouvertures changent (voir `nix/notification.nix`). S'il
//! n'y a encore rien à annoncer, il arme un minuteur pour la suite et s'arrête.

use std::{
    io::{self, Read},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
    process::{Child, Command, Stdio},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use loquet::protocol::{OPENINGS_CHANGED_PATH, Request, Status};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::inotify,
    io::{Errno, retry_on_intr},
    process::{Pid, Signal, kill_process},
    time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, timerfd_create,
        timerfd_settime,
    },
};

use crate::{
    apply, args::DEFAULT_EXTENSION, describe_opening, describe_time_left, fetch_status,
    messages::Messages, share,
};

/// On prévient quand il reste ce temps, en secondes.
const NOTICE: u64 = 5 * 60;

/// En dessous, attendre coûte moins que s'arrêter et être relancé.
const SHORT_WAIT: u64 = 60;

/// À l'ouverture de la session, le bureau peut ne pas être encore prêt.
const RETRY: Duration = Duration::from_secs(5);

/// Le service et le minuteur portent le même nom.
const UNIT: &str = "loquet-notify";

/// Ce que `notify-send` écrit quand on appuie sur le bouton.
const EXTEND: &str = "extend";

/// La fin d'une ouverture ou d'un partage.
struct Ending {
    /// Celui de l'ouverture. Il change à chaque prolongation.
    opening: u64,
    /// Ce qui se ferme, à qui, et dans combien de temps.
    text: String,
    left: u64,
    extension: Request,
}

/// Une fin annoncée.
struct Notice {
    opening: u64,
    /// Ce que demande le bouton. Absent une fois demandé.
    extension: Option<Request>,
    popup: Popup,
}

enum Popup {
    /// À afficher à partir de cet instant.
    Due(Instant),
    /// `notify-send`, et ce qu'il a écrit.
    Shown(Child, Vec<u8>),
    /// L'ouverture n'est pas annoncée deux fois.
    Closed,
}

pub fn run(messages: &'static Messages) -> Result<(), String> {
    let watch = Watch::new().map_err(|error| format!("{OPENINGS_CHANGED_PATH}: {error}"))?;
    let mut notices: Vec<Notice> = Vec::new();
    // À part : le mot de passe d'un accès sensible peut se faire attendre.
    let mut extensions: Vec<JoinHandle<()>> = Vec::new();
    loop {
        watch.changes.forget().map_err(|error| error.to_string())?;
        let status = fetch_status(messages)?;
        let endings = endings(&status, messages);

        notices.retain_mut(|notice| {
            let is_kept = endings.iter().any(|end| end.opening == notice.opening);
            if !is_kept {
                notice.withdraw();
            }
            is_kept
        });
        // La prochaine annonce, ou la prochaine fin de ce qui est annoncé.
        let next = endings
            .iter()
            .map(|Ending { left, .. }| if *left > NOTICE { left - NOTICE } else { *left })
            .min();
        for ending in endings {
            let mut known = notices.iter_mut();
            match known.find(|notice| notice.opening == ending.opening) {
                Some(notice) => notice.follow(ending, messages),
                None if ending.left <= NOTICE => notices.push(Notice::new(ending, messages)),
                None => {}
            }
        }

        let wait = next.filter(|next| !notices.is_empty() || *next <= SHORT_WAIT);
        let Some(wait) = wait else {
            if !extensions.is_empty() {
                for extension in extensions.drain(..) {
                    let _ = extension.join();
                }
                continue;
            }
            wake_up_in(next);
            // systemd ne voit pas les changements faits pendant qu'on tourne.
            if watch.has_changed().map_err(|error| error.to_string())? {
                continue;
            }
            return Ok(());
        };
        let retries = notices.iter().any(|n| matches!(n.popup, Popup::Due(_)));
        let wait = Duration::from_secs(wait);
        let clicked = watch
            .wait(if retries { wait.min(RETRY) } else { wait }, &mut notices)
            .map_err(|error| error.to_string())?;
        extensions.extend(
            clicked
                .into_iter()
                .map(|request| thread::spawn(move || extend(request, messages))),
        );
    }
}

fn extend(request: Request, messages: &Messages) {
    if let Err(explanation) = apply(request, messages) {
        warn(messages.not_extended, &explanation);
    }
}

/// Affiche une notification simple.
pub fn warn(title: &str, body: &str) {
    if let Err(error) = notify_send(&[], title, body).status() {
        eprintln!("notify-send: {error}");
    }
}

/// Ce dont la fin mérite d'être annoncée. L'annoncer tout de suite après l'avoir demandé ne
/// servirait à rien.
fn endings(status: &Status, messages: &Messages) -> Vec<Ending> {
    let groups = status.groups.iter();
    let openings = groups.flat_map(|group| group.openings.iter().map(move |o| (group, o)));
    let openings = openings
        .filter(|(_, opening)| opening.seconds_given.is_some_and(|given| given > NOTICE))
        .filter_map(|(group, opening)| {
            Some(Ending {
                opening: opening.id,
                text: format!("{}: {}", group.name, describe_opening(opening, messages)),
                left: opening.seconds_left?,
                extension: Request::Extend {
                    group: group.name.clone(),
                    scope: opening.scope.clone(),
                    seconds: DEFAULT_EXTENSION,
                    opening: Some(opening.id),
                },
            })
        });
    // Pendant une coupure, personne ne joint un partage : rien n'est à prolonger.
    let shares = status.shares.iter();
    let shares = shares.filter(|share| share.active && share.seconds_given > NOTICE);
    let shares = shares.map(|share| {
        let with = share::with(&share.with, messages);
        let left = describe_time_left(share.seconds_left, messages);
        Ending {
            opening: share.opening,
            text: format!("{}: {with}, {left}", share::name(share)),
            left: share.seconds_left,
            extension: Request::ShareExtend {
                number: share.number,
                seconds: DEFAULT_EXTENSION,
                opening: Some(share.opening),
            },
        }
    });
    openings.chain(shares).collect()
}

impl Notice {
    fn new(ending: Ending, messages: &Messages) -> Self {
        let mut notice = Self {
            opening: ending.opening,
            extension: Some(ending.extension),
            popup: Popup::Due(Instant::now()),
        };
        notice.show_if_due(&ending.text, messages);
        notice
    }

    /// Un groupe a pu changer de nom.
    fn follow(&mut self, ending: Ending, messages: &Messages) {
        self.extension = Some(ending.extension);
        self.show_if_due(&ending.text, messages);
    }

    fn show_if_due(&mut self, text: &str, messages: &Messages) {
        if !matches!(self.popup, Popup::Due(time) if time <= Instant::now()) {
            return;
        }
        // Affichée jusqu'à ce qu'on y réponde, ou qu'on la retire.
        let action = format!("--action={EXTEND}={}", messages.extend_button);
        let options = ["--expire-time=0", "--print-id", &action];
        let child = notify_send(&options, messages.ending_soon, text)
            .stdout(Stdio::piped())
            .spawn();
        self.popup = match child {
            Ok(child) => Popup::Shown(child, Vec::new()),
            Err(error) => {
                eprintln!("notify-send: {error}");
                Popup::Closed
            }
        };
    }

    fn withdraw(&mut self) {
        if let Popup::Shown(child, _) = &mut self.popup {
            // `notify-send` ferme sa notification quand on l'interrompt.
            let _ = kill_process(Pid::from_child(child), Signal::INT);
            let _ = child.wait();
        }
        self.popup = Popup::Closed;
    }

    fn output(&self) -> Option<BorrowedFd<'_>> {
        match &self.popup {
            Popup::Shown(child, _) => child.stdout.as_ref().map(AsFd::as_fd),
            _ => None,
        }
    }

    /// Lit ce que `notify-send` vient d'écrire. Vrai si le bouton a été utilisé.
    fn read_answer(&mut self) -> bool {
        let Popup::Shown(child, output) = &mut self.popup else {
            return false;
        };
        let mut chunk = [0; 64];
        let stdout = child.stdout.as_mut().expect("stdout is piped");
        let length = stdout.read(&mut chunk).unwrap_or(0);
        output.extend(&chunk[..length]);
        // D'abord le numéro de la notification, puis le bouton.
        let text = String::from_utf8_lossy(output);
        let clicked = text.lines().nth(1) == Some(EXTEND);
        if length > 0 && !clicked {
            return false;
        }
        let was_shown = !text.starts_with("0\n");
        let _ = child.wait();
        self.popup = if was_shown {
            Popup::Closed
        } else {
            Popup::Due(Instant::now() + RETRY)
        };
        clicked
    }
}

fn notify_send(options: &[&str], title: &str, body: &str) -> Command {
    let mut command = Command::new("notify-send");
    command.arg("--app-name=Loquet").args(options);
    // Un nom de fichier peut commencer par un tiret.
    command.args(["--", title, &escape(body)]);
    command
}

/// Le texte d'une notification peut contenir des balises, et `notify-send` y lit en
/// plus des séquences comme `\n`.
fn escape(text: &str) -> String {
    escape_markup(text).replace('\\', "\\\\")
}

pub fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Fait relancer ce programme par systemd plus tard, ou plus du tout. Un minuteur
/// systemd ne compte la veille que s'il vise une heure : il faut donc refaire le
/// calcul quand l'heure est réglée.
fn wake_up_in(seconds: Option<u64>) {
    // Il n'y en a pas forcément un.
    let _ = Command::new("systemctl")
        .args(["--user", "--quiet", "stop", &format!("{UNIT}.timer")])
        .stderr(Stdio::null())
        .status();
    let Some(seconds) = seconds else {
        return;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let armed = Command::new("systemd-run")
        .args(["--user", "--quiet", "--on-clock-change"])
        .arg(format!("--unit={UNIT}"))
        .arg(format!("--on-calendar=@{}", now.as_secs() + seconds))
        .arg("--timer-property=AccuracySec=1s")
        .status();
    match armed {
        Ok(status) if status.success() => {}
        other => eprintln!("systemd-run: {other:?}"),
    }
}

/// Lisible quand `loquetd` signale un changement.
pub struct Changes(pub OwnedFd);

impl Changes {
    pub fn watch() -> io::Result<Self> {
        let changes =
            inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)?;
        inotify::add_watch(
            &changes,
            Path::new(OPENINGS_CHANGED_PATH),
            inotify::WatchFlags::CLOSE_WRITE,
        )?;
        Ok(Self(changes))
    }

    /// Oublie les changements déjà signalés.
    pub fn forget(&self) -> io::Result<()> {
        let mut events = [0; 4096];
        loop {
            match rustix::io::read(&self.0, &mut events) {
                Ok(_) => {}
                Err(Errno::AGAIN) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
    }
}

/// De quoi attendre un changement des ouvertures, une réponse ou une échéance.
struct Watch {
    changes: Changes,
    /// Compte la veille, contrairement au délai de `poll`.
    timer: OwnedFd,
}

impl Watch {
    fn new() -> io::Result<Self> {
        let changes = Changes::watch()?;
        let timer = timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::CLOEXEC)?;
        Ok(Self { changes, timer })
    }

    fn has_changed(&self) -> io::Result<bool> {
        let mut changes = [PollFd::new(&self.changes.0, PollFlags::IN)];
        let now = Timespec::default();
        Ok(retry_on_intr(|| poll(&mut changes, Some(&now)))? > 0)
    }

    /// Les demandes faites entre-temps avec le bouton d'une notification.
    fn wait(&self, longest: Duration, notices: &mut [Notice]) -> io::Result<Vec<Request>> {
        let once = Itimerspec {
            it_interval: Timespec::default(),
            it_value: Timespec {
                tv_sec: longest.as_secs() as i64,
                tv_nsec: 0,
            },
        };
        timerfd_settime(&self.timer, TimerfdTimerFlags::empty(), &once)?;

        let popups: Vec<(usize, _)> = notices
            .iter()
            .enumerate()
            .filter_map(|(index, notice)| Some((index, notice.output()?)))
            .collect();
        let mut waited: Vec<PollFd> = popups
            .iter()
            .map(|(_, output)| *output)
            .chain([self.changes.0.as_fd(), self.timer.as_fd()])
            .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN))
            .collect();
        retry_on_intr(|| poll(&mut waited, None))?;
        let answered: Vec<usize> = popups
            .iter()
            .zip(&waited)
            .filter(|(_, fd)| !fd.revents().is_empty())
            .map(|((index, _), _)| *index)
            .collect();
        Ok(answered
            .into_iter()
            .filter_map(|index| {
                let notice = &mut notices[index];
                let is_wanted = notice.read_answer();
                notice.extension.take_if(|_| is_wanted)
            })
            .collect())
    }
}
