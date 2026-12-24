//! La coupure d'urgence. Elle vide les chaînes par lesquelles passent tous les
//! groupes ; ce qui n'est accepté nulle part est bloqué.
//!
//! Elle est notée à deux endroits :
//! - sur le disque, par un fichier vide, pour le prochain démarrage ;
//! - dans [`RUNTIME_DIR`], par les règles que le pare-feu inclut. Sans ce fichier,
//!   les groupes sont coupés : seule la preuve qu'il n'y a pas de coupure les rend.

use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::{
    filter::{self, RUNTIME_DIR},
    imports::is_imported,
};

fn rules_file() -> PathBuf {
    Path::new(RUNTIME_DIR).join("groups.nft")
}

/// Au démarrage, avant le pare-feu : rend les groupes si aucune coupure n'est notée
/// sur le disque. Ensuite, c'est au service de décider.
pub fn boot(marker: &Path) -> io::Result<()> {
    if filter::is_loaded()? || marker.try_exists()? {
        return Ok(());
    }
    match File::create_new(rules_file()) {
        Ok(mut file) => file
            .write_all(groups_rules(false).as_bytes())
            // Des règles coupées au milieu empêcheraient le pare-feu de démarrer.
            .inspect_err(|_| _ = fs::remove_file(rules_file())),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// Dans le doute, la coupure est en cours.
pub fn is_on(marker: &Path) -> bool {
    let noted_on_disk = marker.try_exists().unwrap_or(true);
    let applied = match fs::read(rules_file()) {
        Ok(rules) => rules.is_empty(),
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    };
    noted_on_disk || applied
}

/// Coupe tout de suite. Ne lit rien et n'a pas besoin du disque.
pub fn cut<'a>(mut links: impl Iterator<Item = &'a String>) -> io::Result<()> {
    let mut has_link = || links.any(|name| has_interface(name)) || has_imported_link();
    // Le fichier d'abord : un rechargement du pare-feu ne doit pas annuler la suite.
    // Le vider marche même sans place pour un nouveau.
    let noted = write_rules(true).or_else(|_| File::create(rules_file()).map(drop));
    match filter::load(&transaction(true)) {
        // Le pare-feu est arrêté, et les liens aussi : il n'y a rien à couper.
        Err(_) if !has_link() => noted,
        Err(error) => Err(error),
        Ok(()) => noted,
    }
}

fn has_imported_link() -> bool {
    let interfaces = fs::read_dir("/sys/class/net").into_iter().flatten();
    let mut names = interfaces.flatten().map(|entry| entry.file_name());
    names.any(|name| name.to_str().is_some_and(is_imported))
}

fn has_interface(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

/// Note la coupure pour le prochain démarrage.
pub fn save(marker: &Path) -> io::Result<()> {
    File::create(marker)?.sync_all()?;
    sync_directory(marker)
}

pub fn forget(marker: &Path) -> io::Result<()> {
    match fs::remove_file(marker) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    // Au pire, la coupure revient après une panne de courant.
    if let Err(error) = sync_directory(marker) {
        eprintln!("{}: {error}", marker.display());
    }
    Ok(())
}

fn sync_directory(file: &Path) -> io::Result<()> {
    let directory = file.parent().expect("the marker is in a directory");
    File::open(directory)?.sync_all()
}

/// Pour les prochains chargements du pare-feu.
pub fn write_rules(locked: bool) -> io::Result<()> {
    filter::replace_file(&rules_file(), groups_rules(locked).as_bytes())
}

/// Les commandes qui remplissent ou vident les chaînes. Elles échouent si la table
/// ne les a pas : les créer ferait croire à une coupure sans effet.
pub fn transaction(locked: bool) -> String {
    let flush: String = filter::CHAINS
        .iter()
        .map(|(suffix, _)| format!("flush chain inet loquet groups_{suffix}\n"))
        .collect();
    format!("{flush}table inet loquet {{\n{}}}\n", groups_rules(locked))
}

fn groups_rules(locked: bool) -> String {
    if locked {
        return String::new();
    }
    filter::CHAINS
        .iter()
        .map(|(suffix, _)| {
            let mut jumps = format!("jump permanent_{suffix}\njump openings_{suffix}\n");
            let mut shares = String::new();
            if *suffix != "forward" {
                // En premier : le port d'un partage n'est qu'à ses destinataires, même si une
                // autorisation le donne à d'autres.
                jumps.insert_str(0, &format!("jump shares_{suffix}\n"));
                // Une version plus ancienne du pare-feu ne connaît pas cette chaîne.
                shares = filter::block(&format!("shares_{suffix}"), "");
            }
            shares + &filter::block(&format!("groups_{suffix}"), &jumps)
        })
        .collect()
}
