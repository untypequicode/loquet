//! Ce qui est partagé, et rien d'autre. Chaque fichier est ouvert à partir du dossier partagé,
//! et le noyau refuse lui-même d'en sortir ou de suivre un lien symbolique.

use std::{
    collections::BinaryHeap,
    fs::File,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::{FileExt, MetadataExt},
    },
};

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, openat2, statat};

use loquet::text::without_accent;

use super::http;

/// Au-delà, seuls les premiers éléments d'un dossier sont listés.
const MAX_LISTED: usize = 10_000;

/// De quoi reconnaître un texte.
const SAMPLE: usize = 64 * 1024;

/// Lire seulement, sans attendre l'autre bout d'un tube, ni prendre un terminal.
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// Le fichier ou le dossier partagé, déjà ouvert.
pub struct Root {
    file: File,
    /// Le nom du partage.
    pub name: String,
    pub is_folder: bool,
}

pub enum Found {
    File(Shown),
    /// Le dossier, sans son `index.html`.
    Folder(File),
    /// Un dossier dont l'adresse doit finir par « / », sinon ses liens mèneraient à côté.
    NeedsSlash,
    /// Le fichier partagé seul, demandé par « / ».
    Alone,
    Missing,
    /// Le fichier partagé seul a été supprimé, ou remplacé par un autre.
    Replaced,
}

/// Un fichier à envoyer.
pub struct Shown {
    pub file: File,
    pub size: u64,
    pub kind: String,
    /// Change dès que le fichier change.
    pub tag: String,
    /// En secondes depuis 1970.
    pub modified: i64,
}

/// Le contenu d'un dossier.
pub struct List {
    /// Les premiers, dans l'ordre.
    pub entries: Vec<Entry>,
    /// Combien il y en a en tout.
    pub total: usize,
}

pub struct Entry {
    pub name: String,
    pub is_folder: bool,
    pub size: u64,
}

/// La place d'un élément : les dossiers, puis par nom.
type Rank = (bool, Vec<u8>, String);

/// Ouvre ce que le propriétaire a choisi. `path` : sans lien symbolique.
pub fn open(path: &str) -> io::Result<File> {
    let flags = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    // D'abord sans rien ouvrir : un tube ou un périphérique ne doit même pas le savoir.
    let known = openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        flags,
    )?;
    check_kind(&File::from(known))?;
    let file = File::from(openat2(CWD, path, READ, Mode::empty(), flags)?);
    check_kind(&file)?;
    Ok(file)
}

/// Vrai si c'est un dossier. Une erreur si ce n'est ni un fichier, ni un dossier.
fn check_kind(file: &File) -> io::Result<bool> {
    let metadata = file.metadata()?;
    if metadata.is_dir() || metadata.is_file() {
        Ok(metadata.is_dir())
    } else {
        Err(io::ErrorKind::InvalidInput.into())
    }
}

fn open_beneath(folder: impl AsFd, path: &str, flags: OFlags) -> io::Result<OwnedFd> {
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    Ok(openat2(folder, path, flags, Mode::empty(), resolve)?)
}

impl Root {
    pub fn new(file: File, name: String) -> io::Result<Self> {
        Ok(Self {
            is_folder: check_kind(&file)?,
            file,
            name,
        })
    }

    /// Une erreur du disque vaut une absence : celui qui demande n'a pas à en savoir plus.
    pub fn find(&self, path: &http::Path) -> Found {
        let found = if self.is_folder {
            self.find_beneath(path)
        } else {
            self.find_alone(path)
        };
        found.unwrap_or(Found::Missing)
    }

    fn find_alone(&self, path: &http::Path) -> io::Result<Found> {
        Ok(match &path.parts[..] {
            [] => Found::Alone,
            [name] if *name == self.name && !path.is_folder => {
                if self.file.metadata()?.nlink() == 0 {
                    return Ok(Found::Replaced);
                }
                Found::File(Shown::new(self.file.try_clone()?, &self.name)?)
            }
            _ => Found::Missing,
        })
    }

    fn find_beneath(&self, path: &http::Path) -> io::Result<Found> {
        let name = path.parts.last().map_or("", String::as_str);
        let inside = match path.parts.join("/") {
            inside if inside.is_empty() => ".".to_owned(),
            inside => inside,
        };
        let known = File::from(open_beneath(
            &self.file,
            &inside,
            OFlags::PATH | OFlags::CLOEXEC,
        )?);
        let is_folder = check_kind(&known)?;
        if !is_folder {
            if path.is_folder {
                return Ok(Found::Missing);
            }
            return self.read(&inside, name).map(Found::File);
        }
        if !path.is_folder {
            return Ok(Found::NeedsSlash);
        }
        let folder = open_beneath(&self.file, &inside, READ | OFlags::DIRECTORY)?;
        if let Ok(index) = self.read(&format!("{inside}/index.html"), "index.html") {
            return Ok(Found::File(index));
        }
        Ok(Found::Folder(folder.into()))
    }

    fn read(&self, inside: &str, name: &str) -> io::Result<Shown> {
        // Encore en deux fois, comme dans [`open`].
        let known = open_beneath(&self.file, inside, OFlags::PATH | OFlags::CLOEXEC)?;
        if check_kind(&File::from(known))? {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        let file = File::from(open_beneath(&self.file, inside, READ)?);
        if check_kind(&file)? {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        Shown::new(file, name)
    }
}

impl Shown {
    fn new(file: File, name: &str) -> io::Result<Self> {
        let metadata = file.metadata()?;
        let mut sample = vec![0; SAMPLE.min(metadata.len() as usize)];
        let length = file.read_at(&mut sample, 0)?;
        sample.truncate(length);
        Ok(Self {
            kind: kind(name, &sample),
            size: metadata.len(),
            tag: format!(
                "\"{:x}-{:x}-{:x}.{:x}\"",
                metadata.ino(),
                metadata.len(),
                metadata.mtime(),
                metadata.mtime_nsec()
            ),
            modified: metadata.mtime(),
            file,
        })
    }
}

/// Ce que contient un dossier, sans ce qui n'est pas servi.
pub fn list(folder: &File) -> io::Result<List> {
    // Les premiers de tous ceux déjà lus : le noyau les donne dans le désordre.
    let mut first: BinaryHeap<Rank> = BinaryHeap::new();
    let mut total = 0;
    for entry in Dir::read_from(folder)? {
        let entry = entry?;
        // Un nom qui n'est pas en UTF-8 n'a pas d'adresse sûre.
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if !http::is_visible(name) {
            continue;
        }
        let kind = match entry.file_type() {
            FileType::Unknown => kind_of(folder, name),
            kind => Some((kind, 0)),
        };
        let is_folder = match kind {
            Some((FileType::Directory, _)) => true,
            Some((FileType::RegularFile, _)) => false,
            _ => continue,
        };
        total += 1;
        first.push((!is_folder, natural(name), name.to_owned()));
        if first.len() > MAX_LISTED {
            first.pop();
        }
    }
    let first = first.into_sorted_vec().into_iter();
    let entries = first.map(|(is_file, _, name)| Entry {
        size: kind_of(folder, &name).map_or(0, |(_, size)| size),
        is_folder: !is_file,
        name,
    });
    Ok(List {
        entries: entries.collect(),
        total,
    })
}

/// Le type et la taille, sans suivre un lien symbolique.
fn kind_of(folder: &File, name: &str) -> Option<(FileType, u64)> {
    let stat = statat(folder, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    Some((FileType::from_raw_mode(stat.st_mode), stat.st_size as u64))
}

/// De quoi ranger les noms comme on les lit : sans les accents ni les majuscules, et `img2`
/// avant `img10`.
fn natural(name: &str) -> Vec<u8> {
    let mut key = Vec::new();
    let mut letters = name.chars().flat_map(char::to_lowercase).peekable();
    while let Some(letter) = letters.next() {
        if !letter.is_ascii_digit() {
            match without_accent(letter) {
                // Un accent écrit à part de sa lettre.
                None if ('\u{300}'..='\u{36f}').contains(&letter) => {}
                Some(plain) => key.extend(plain.bytes()),
                None => key.extend(letter.encode_utf8(&mut [0; 4]).bytes()),
            }
            continue;
        }
        let mut number = vec![letter as u8];
        while let Some(digit) = letters.next_if(char::is_ascii_digit) {
            number.push(digit as u8);
        }
        // Le nombre le plus long est le plus grand.
        let zeros = number.iter().take_while(|digit| **digit == b'0').count();
        let number = &number[zeros..];
        key.extend([b'0', number.len() as u8]);
        key.extend(number);
    }
    key
}

/// Le type à annoncer. Le navigateur ne le devine pas : il s'y tient.
fn kind(name: &str, sample: &[u8]) -> String {
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    let known = match extension.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "xml" => "text/xml",
        "xhtml" => "application/xhtml+xml",
        "txt" | "log" | "ini" | "conf" | "toml" | "yaml" | "yml" | "sh" | "nix" | "rs" => {
            "text/plain"
        }
        "md" => "text/markdown",
        "csv" => "text/csv",
        "vtt" => "text/vtt",
        "ics" => "text/calendar",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "heic" => "image/heic",
        "jxl" => "image/jxl",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "tif" | "tiff" => "image/tiff",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "mov" => "video/quicktime",
        "avi" => "video/x-msvideo",
        "ogv" => "video/ogg",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "epub" => "application/epub+zip",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "zst" => "application/zstd",
        "xz" => "application/x-xz",
        "bz2" => "application/x-bzip2",
        "7z" => "application/x-7z-compressed",
        "rar" => "application/vnd.rar",
        "tar" => "application/x-tar",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "iso" | "img" | "bin" | "exe" | "deb" | "rpm" | "apk" => "application/octet-stream",
        _ if is_utf8(sample) && !sample.contains(&0) => "text/plain",
        _ => "application/octet-stream",
    };
    let is_text = known.starts_with("text/")
        || known.ends_with("+xml") && known != "image/svg+xml"
        || known.ends_with("json");
    // Un texte dans un autre encodage le dit parfois lui-même : on ne le contredit pas.
    if is_text && is_utf8(sample) {
        format!("{known}; charset=utf-8")
    } else {
        known.to_owned()
    }
}

/// L'échantillon peut couper un caractère en deux.
fn is_utf8(sample: &[u8]) -> bool {
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(error) => error.error_len().is_none() && sample.len() == SAMPLE,
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink, path::PathBuf};

    use rustix::fs::mknodat;

    use super::*;

    fn folder(test: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("loquet-{test}-{}", std::process::id()));
        _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(folder.join("partage/photos/.cache")).unwrap();
        fs::canonicalize(folder).unwrap()
    }

    fn found(root: &Root, target: &str) -> String {
        let Some(path) = http::path(target) else {
            return "refused".to_owned();
        };
        match root.find(&path) {
            Found::File(shown) => {
                let mut content = vec![0; shown.size as usize];
                shown.file.read_exact_at(&mut content, 0).unwrap();
                String::from_utf8(content).unwrap()
            }
            Found::Folder(folder) => {
                let list = list(&folder).unwrap();
                let names: Vec<String> = list.entries.into_iter().map(|entry| entry.name).collect();
                format!("[{}]", names.join(", "))
            }
            Found::NeedsSlash => "slash".to_owned(),
            Found::Alone => "alone".to_owned(),
            Found::Missing => "missing".to_owned(),
            Found::Replaced => "replaced".to_owned(),
        }
    }

    #[test]
    fn nothing_leads_out_of_the_folder() {
        let outside = folder("files");
        let shared = outside.join("partage");
        fs::write(outside.join("secret.txt"), "secret").unwrap();
        fs::write(shared.join("été.txt"), "bonjour").unwrap();
        fs::write(shared.join("photos/b.jpg"), "b").unwrap();
        fs::write(shared.join("photos/A.jpg"), "a").unwrap();
        for hidden in [".env", "photos/.cache/x", "photos/.hidden"] {
            fs::write(shared.join(hidden), "secret").unwrap();
        }
        symlink("../secret.txt", shared.join("lien.txt")).unwrap();
        symlink("..", shared.join("haut")).unwrap();
        symlink("été.txt", shared.join("dedans.txt")).unwrap();
        symlink("/proc/self/root", shared.join("racine")).unwrap();
        mknodat(CWD, shared.join("tube"), FileType::Fifo, Mode::RWXU, 0).unwrap();

        let path = shared.to_str().unwrap();
        let root = Root::new(open(path).unwrap(), "partage".to_owned()).unwrap();
        assert_eq!(found(&root, "/"), "[photos, été.txt]");
        assert_eq!(found(&root, "/%C3%A9t%C3%A9.txt"), "bonjour");
        assert_eq!(found(&root, "/photos"), "slash");
        assert_eq!(found(&root, "/photos/"), "[A.jpg, b.jpg]");
        for missing in [
            "/lien.txt",
            "/haut/",
            "/haut/secret.txt",
            "/dedans.txt",
            "/racine/etc/passwd",
            "/tube",
            "/photos/b.jpg/",
            "/x",
        ] {
            assert_eq!(found(&root, missing), "missing", "{missing}");
        }
        for refused in [
            "/.env",
            "/photos/.cache/x",
            "/photos/.hidden",
            "/../secret.txt",
        ] {
            assert_eq!(found(&root, refused), "refused", "{refused}");
        }
        fs::write(shared.join("photos/index.html"), "index").unwrap();
        assert_eq!(found(&root, "/photos/"), "index");
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn names_are_sorted_as_they_are_read() {
        let mut names = [
            "img10.png",
            "Zoé",
            "eau",
            "IMG2.png",
            "été",
            "img02b",
            "abc",
            "Ecole",
        ];
        names.sort_by_key(|name| natural(name));
        let sorted = [
            "abc",
            "eau",
            "Ecole",
            "été",
            "IMG2.png",
            "img02b",
            "img10.png",
            "Zoé",
        ];
        assert_eq!(names, sorted);
    }

    #[test]
    fn a_huge_folder_shows_its_first_names() {
        let folder = folder("huge");
        for number in 0..MAX_LISTED + 5 {
            File::create(folder.join(format!("img{number}"))).unwrap();
        }
        let list = list(&File::open(&folder).unwrap()).unwrap();
        assert_eq!(list.total, MAX_LISTED + 6);
        assert_eq!(list.entries.len(), MAX_LISTED);
        // Le dossier d'abord, puis tous les premiers, sans trou.
        assert_eq!(list.entries[0].name, "partage");
        for (number, entry) in list.entries[1..].iter().enumerate() {
            assert_eq!(entry.name, format!("img{number}"));
        }
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_file_is_served_alone() {
        let folder = folder("file");
        fs::write(folder.join("a.html"), "a").unwrap();
        fs::write(folder.join("b.html"), "b").unwrap();
        let path = folder.join("a.html");
        let root = Root::new(open(path.to_str().unwrap()).unwrap(), "a.html".to_owned()).unwrap();
        assert_eq!(found(&root, "/"), "alone");
        assert_eq!(found(&root, "/a.html"), "a");
        assert_eq!(found(&root, "/b.html"), "missing");
        fs::rename(folder.join("b.html"), &path).unwrap();
        assert_eq!(found(&root, "/a.html"), "replaced");
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_device_or_a_pipe_is_not_opened() {
        let folder = folder("pipe");
        let pipe = folder.join("tube");
        mknodat(CWD, &pipe, FileType::Fifo, Mode::RWXU, 0).unwrap();
        for path in [pipe.to_str().unwrap(), "/dev/null"] {
            assert_eq!(open(path).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_text_says_its_encoding_only_when_it_is_known() {
        assert_eq!(kind("a.HTML", "é".as_bytes()), "text/html; charset=utf-8");
        assert_eq!(kind("a.html", b"\xe9 "), "text/html");
        assert_eq!(
            kind("LISEZMOI", "é".as_bytes()),
            "text/plain; charset=utf-8"
        );
        assert_eq!(kind("a.dat", b"a\0b"), "application/octet-stream");
        assert_eq!(kind("a.png", b"\x89PNG"), "image/png");
        // Un caractère coupé à la fin de l'échantillon.
        let mut cut = vec![b'a'; SAMPLE - 1];
        cut.push(0xc3);
        assert_eq!(kind("a", &cut), "text/plain; charset=utf-8");
    }
}
