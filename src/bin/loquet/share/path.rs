//! Le chemin à partager : ce qu'un terminal écrit quand on y glisse un fichier, et ce que
//! Loquet refuse de partager.

use std::{
    env, fs, io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
};

use loquet::url;

use super::files;
use crate::messages::Messages;

/// Des secrets, ou l'état du système. Une clé USB, sous `/run/media`, reste permise.
const SYSTEM: [&str; 10] = [
    "/boot", "/dev", "/etc", "/nix", "/proc", "/root", "/run", "/sys", "/usr", "/var",
];
const REMOVABLE: &str = "/run/media";

/// Ce qu'on a glissé ou collé.
#[derive(Debug, PartialEq)]
pub enum Dropped {
    Path(String),
    Several(usize),
    /// Ce n'est pas un chemin.
    Other,
}

/// Un fichier ou un dossier qu'on peut partager, déjà ouvert.
pub struct Chosen {
    pub path: String,
    pub file: fs::File,
    /// Le chemin demandé passait par un lien symbolique.
    pub was_link: bool,
}

/// Lit ce qu'écrit un terminal : un chemin tel quel, entre guillemets, avec des « \ », ou une
/// adresse `file://`. `exists` : si ce chemin mène quelque part.
pub fn dropped(text: &str, exists: impl Fn(&str) -> bool) -> Dropped {
    let text = text.trim();
    // Certains terminaux ne protègent pas les espaces.
    if is_path(text) && !text.starts_with("file:") && exists(text) {
        return Dropped::Path(text.to_owned());
    }
    // Une apostrophe n'a pas de sens particulier dans une adresse.
    let words = if text.starts_with("file://") {
        Some(text.split_whitespace().map(str::to_owned).collect())
    } else {
        shell_words(text)
    };
    let words: Vec<String> = words.unwrap_or_default();
    match &words[..] {
        [one] if is_path(one) => Dropped::Path(from_uri(one)),
        [_, _, ..] if words.iter().all(|word| is_path(word)) => Dropped::Several(words.len()),
        // Un chemin avec des espaces, qui n'existe pas : la suite le dira.
        _ if is_path(text) && !text.contains('\n') => Dropped::Path(text.to_owned()),
        _ => Dropped::Other,
    }
}

fn is_path(word: &str) -> bool {
    word.starts_with('/') || word.starts_with("~/") || word.starts_with("file://")
}

/// Le chemin que donne `file:///…`, s'il est sur ce PC. Le texte lui-même dans le doute.
fn from_uri(word: &str) -> String {
    let path = || {
        let (host, path) = word.strip_prefix("file://")?.split_once('/')?;
        let pc = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        let is_here = host.is_empty() || host == "localhost" || host == pc.trim();
        let path = String::from_utf8(url::decode(path)?).ok()?;
        is_here.then(|| format!("/{path}"))
    };
    path().unwrap_or_else(|| word.to_owned())
}

/// Les mots d'une ligne de shell. Rien si un guillemet n'est pas fermé.
fn shell_words(text: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut letters = text.chars();
    while let Some(letter) = letters.next() {
        match letter {
            c if c.is_whitespace() => words.extend(word.take()),
            '\'' => {
                let word = word.get_or_insert_default();
                loop {
                    match letters.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                }
            }
            '"' => {
                let word = word.get_or_insert_default();
                loop {
                    match letters.next()? {
                        '"' => break,
                        '\\' => match letters.next()? {
                            c @ ('"' | '\\' | '$' | '`') => word.push(c),
                            c => word.extend(['\\', c]),
                        },
                        c => word.push(c),
                    }
                }
            }
            '\\' => word.get_or_insert_default().push(letters.next()?),
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    Some(words)
}

/// Le `~` que le shell remplace en ligne de commande.
pub fn at_home(path: &str) -> String {
    match (path.strip_prefix("~/"), env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => path.to_owned(),
    }
}

/// Ouvre ce qu'il faut partager, ou explique pourquoi Loquet ne le partage pas.
pub fn choose(path: &str, messages: &Messages) -> Result<Chosen, String> {
    let asked = at_home(path);
    let say = |template: &str, path: &str| {
        // Un nom ne doit pas dérégler le terminal.
        template.replace("{}", &path.escape_debug().to_string())
    };
    let explain = |error: io::Error| match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
            say(messages.share_no_file, &asked)
        }
        io::ErrorKind::PermissionDenied => say(messages.share_unreadable, &asked),
        io::ErrorKind::InvalidInput => say(messages.share_not_a_file, &asked),
        _ => format!("{}: {error}", asked.escape_debug()),
    };
    // Une seule fois : c'est ce chemin-là qui est montré, puis partagé.
    let real = fs::canonicalize(&asked).map_err(explain)?;
    let Some(shown) = real
        .to_str()
        .filter(|path| !path.chars().any(char::is_control))
    else {
        let real = String::from_utf8_lossy(real.as_os_str().as_bytes()).into_owned();
        return Err(say(messages.share_strange_name, &real));
    };
    let home = env::home_dir().filter(|home| home.is_absolute());
    let home = home.map(|home| fs::canonicalize(&home).unwrap_or(home));
    if let Some(problem) = problem(&real, home.as_deref()) {
        let template = match problem {
            Problem::TooWide => messages.share_too_wide,
            Problem::Hidden => messages.share_hidden,
            Problem::System => messages.share_system,
        };
        return Err(say(template, shown));
    }
    if real.is_dir() {
        // Le même dossier peut avoir un autre chemin, comme `/persist/home/alice`.
        match Homes::of_this_pc(home.as_deref()).problem(&real) {
            Some(HomeProblem::IsHome) => return Err(say(messages.share_too_wide, shown)),
            Some(HomeProblem::LooksLike(found)) => {
                let template = messages.share_like_home.replacen("{found}", found, 1);
                return Err(say(&template, shown));
            }
            None => {}
        }
    }
    let file = files::open(shown).map_err(explain)?;
    Ok(Chosen {
        was_link: real != absolute(&asked),
        path: shown.to_owned(),
        file,
    })
}

/// Le chemin entier, sans « . » ni « .. », tel qu'il serait sans aucun lien symbolique.
fn absolute(path: &str) -> PathBuf {
    let whole = env::current_dir().unwrap_or_default().join(path);
    let mut clean = PathBuf::new();
    for part in whole.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => _ = clean.pop(),
            part => clean.push(part),
        }
    }
    clean
}

#[derive(Debug, PartialEq)]
enum Problem {
    /// La racine, ou un dossier personnel entier.
    TooWide,
    Hidden,
    System,
}

/// `path` et `home` : sans lien symbolique.
fn problem(path: &Path, home: Option<&Path>) -> Option<Problem> {
    let holds = |other: &Path| other.starts_with(path);
    // Ce qui est juste sous `/home` est le dossier de quelqu'un.
    let is_someones = path.parent() == Some(Path::new("/home"));
    if path.parent().is_none()
        || is_someones
        || holds(Path::new("/home"))
        || home.is_some_and(holds)
    {
        return Some(Problem::TooWide);
    }
    let is_hidden = |part: Component| part.as_os_str().as_bytes().starts_with(b".");
    if path.components().any(is_hidden) {
        return Some(Problem::Hidden);
    }
    // Un dossier personnel peut être ailleurs, comme `/var/lib/alice`.
    let is_at_home = home.is_some_and(|home| path.starts_with(home));
    let is_removable = path.starts_with(REMOVABLE) && path != Path::new(REMOVABLE);
    let mut system = SYSTEM.iter().map(Path::new);
    let is_system = system.any(|system| path.starts_with(system));
    (is_system && !is_at_home && !is_removable).then_some(Problem::System)
}

/// Ce qu'on ne trouve que dans un dossier personnel, ou dans sa copie.
const HOME_SIGNS: [&str; 3] = [".ssh", ".gnupg", ".config"];

/// Ce qui montre que ce dossier est un projet. Beaucoup y rangent leurs réglages dans
/// `.config`, qui n'est de toute façon jamais servi.
const PROJECT_SIGNS: [&str; 3] = [".git", ".jj", ".hg"];

/// Un dossier de dossiers personnels n'en a pas davantage.
const MAX_CHILDREN: usize = 1000;

#[derive(Debug, PartialEq)]
enum HomeProblem {
    /// Un dossier personnel, ou un dossier qui en contient un.
    IsHome,
    /// Il contient ce qui suit.
    LooksLike(&'static str),
}

/// Les dossiers personnels de ce PC, reconnus à leur place sur le disque : leur chemin peut
/// changer d'une façon de les atteindre à l'autre.
struct Homes(Vec<(u64, u64)>);

impl Homes {
    fn of_this_pc(own: Option<&Path>) -> Self {
        let accounts = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let homes = accounts.lines().filter_map(|line| line.split(':').nth(5));
        let homes = homes.map(Path::new).chain(own);
        Self(homes.filter_map(place).collect())
    }

    fn holds(&self, path: &Path) -> bool {
        place(path).is_some_and(|place| self.0.contains(&place))
    }

    fn problem(&self, folder: &Path) -> Option<HomeProblem> {
        if self.holds(folder) {
            return Some(HomeProblem::IsHome);
        }
        let mut signs = HOME_SIGNS.into_iter();
        // Un fichier dans un autre arbre de travail de git.
        let is_project = || PROJECT_SIGNS.iter().any(|sign| folder.join(sign).exists());
        if let Some(found) = signs
            .find(|sign| folder.join(sign).is_dir() && !(*sign == ".config" && is_project()))
        {
            return Some(HomeProblem::LooksLike(found));
        }
        // `/persist/home`, puis `/persist`.
        let inside = folders_in(folder);
        let deeper = inside.iter().flat_map(|child| folders_in(child));
        let deeper: Vec<PathBuf> = deeper.take(MAX_CHILDREN).collect();
        let mut all = inside.iter().chain(&deeper);
        all.any(|child| self.holds(child) || child.join(".ssh").is_dir())
            .then_some(HomeProblem::IsHome)
    }
}

/// Le disque et le numéro de ce dossier.
fn place(path: &Path) -> Option<(u64, u64)> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.dev(), metadata.ino()))
}

/// Sans suivre de lien symbolique : le partage n'en suit pas non plus.
fn folders_in(folder: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    let folders = entries.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()));
    folders
        .take(MAX_CHILDREN)
        .map(|entry| entry.path())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_terminal_is_understood() {
        let path = "/home/moi/l'été à la mer.html";
        let one = Dropped::Path(path.to_owned());
        for text in [
            // Alacritty, xterm
            "/home/moi/l'été à la mer.html ",
            // GNOME Terminal, foot, Konsole, kitty
            "'/home/moi/l'\\''été à la mer.html' ",
            "'/home/moi/l'\"'\"'été à la mer.html'",
            // Ghostty, WezTerm
            "/home/moi/l\\'été\\ à\\ la\\ mer.html",
            "\"/home/moi/l'été à la mer.html\"\n",
            // Une adresse, comme en donnent les gestionnaires de fichiers.
            "file:///home/moi/l'%C3%A9t%C3%A9%20%C3%A0%20la%20mer.html\r\n",
            "file://localhost/home/moi/l%27%c3%a9t%c3%a9%20%c3%a0%20la%20mer.html",
            "'file:///home/moi/l%27%C3%A9t%C3%A9%20%C3%A0%20la%20mer.html'",
        ] {
            assert_eq!(dropped(text, |known| known == path), one, "{text}");
        }
        assert_eq!(
            dropped("/tmp/cent\\ %20\\\\.txt", |_| false),
            Dropped::Path("/tmp/cent %20\\.txt".to_owned())
        );
        assert_eq!(dropped("~/a", |_| false), Dropped::Path("~/a".to_owned()));
    }

    #[test]
    fn several_files_are_counted_and_the_rest_is_left_alone() {
        let nothing = |_: &str| false;
        for text in [
            "'/a b' '/c'",
            "/a /c ",
            "/a\n/c\n",
            "file:///a%20b\r\nfile:///c\r\n",
        ] {
            assert_eq!(dropped(text, nothing), Dropped::Several(2), "{text}");
        }
        for text in ["", "q!", "bonjour /a", "'", "a/b", "ls -l", "\n"] {
            assert_eq!(dropped(text, nothing), Dropped::Other, "{text}");
        }
        // N'existe pas : l'explication vient ensuite.
        let lost = "/home/moi/pas là.txt";
        assert_eq!(dropped(lost, nothing), Dropped::Path(lost.to_owned()));
        let elsewhere = "file://autre-pc/a";
        assert_eq!(
            dropped(elsewhere, nothing),
            Dropped::Path(elsewhere.to_owned())
        );
        let half = "/home/moi/l'été.txt";
        assert_eq!(dropped(half, nothing), Dropped::Path(half.to_owned()));
    }

    #[test]
    fn a_home_is_known_by_any_path() {
        let folder = env::temp_dir().join(format!("loquet-homes-{}", std::process::id()));
        let at = |path: &str| folder.join(path);
        for path in [
            "persist/home/moi/photos",
            "copie/.gnupg",
            "projet/src",
            "vieux/disque/bob/.ssh",
            "depot/.git",
            "depot/.config",
            "reglages/.git",
            "reglages/.config",
            "reglages/.gnupg",
            "restes/.config",
        ] {
            fs::create_dir_all(at(path)).unwrap();
        }
        // Un fichier de ce nom ne fait pas un dossier personnel.
        fs::write(at("projet/.config"), "").unwrap();
        let homes = Homes(place(&at("persist/home/moi")).into_iter().collect());
        for path in [
            "persist",
            "persist/home",
            "persist/home/moi",
            "vieux/disque",
            "vieux",
        ] {
            assert_eq!(
                homes.problem(&at(path)),
                Some(HomeProblem::IsHome),
                "{path}"
            );
        }
        for (path, found) in [
            ("copie", ".gnupg"),
            ("vieux/disque/bob", ".ssh"),
            ("reglages", ".gnupg"),
            ("restes", ".config"),
        ] {
            assert_eq!(
                homes.problem(&at(path)),
                Some(HomeProblem::LooksLike(found))
            );
        }
        for path in ["persist/home/moi/photos", "projet", "depot"] {
            assert_eq!(homes.problem(&at(path)), None, "{path}");
        }
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn what_holds_secrets_is_refused() {
        let is = |path: &str| problem(Path::new(path), Some(Path::new("/home/moi")));
        for path in ["/", "/home", "/home/moi", "/home/alice"] {
            assert_eq!(is(path), Some(Problem::TooWide), "{path}");
        }
        for path in [
            "/home/moi/.ssh",
            "/home/moi/.gnupg/x",
            "/home/moi/a/.env",
            "/srv/.git",
        ] {
            assert_eq!(is(path), Some(Problem::Hidden), "{path}");
        }
        for path in [
            "/etc",
            "/etc/shadow",
            "/var",
            "/var/lib/x",
            "/nix",
            "/run/user/1000/x",
            "/root/x",
        ] {
            assert_eq!(is(path), Some(Problem::System), "{path}");
        }
        for path in [
            "/home/moi/a",
            "/srv/films",
            "/tmp/a",
            "/run/media/moi/cle",
            "/etcetera",
        ] {
            assert_eq!(is(path), None, "{path}");
        }
        let elsewhere = Path::new("/var/lib/moi");
        assert_eq!(problem(&elsewhere.join("photos"), Some(elsewhere)), None);
        assert_eq!(problem(elsewhere, Some(elsewhere)), Some(Problem::TooWide));
    }
}
