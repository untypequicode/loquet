//! Ce qu'il faut en plus hors de NixOS (`nix/linux-packages.nix`) : rien n'y empêche un autre
//! programme de vider tout le pare-feu, et `/etc/hosts` appartient au propriétaire. Voir l'ADR 16.

use std::{
    error::Error,
    fs::{self, File},
    io::{self, Write as _},
    os::unix::fs::{MetadataExt, chown},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustix::{
    io::{Errno, retry_on_intr},
    net::{RecvFlags, recv},
};

use crate::{
    filter,
    links::{FIREWALL_UNIT, run},
    names::HOSTS_FILE,
    systemd_socket,
    watch::tell_ready,
};

const HOSTS: &str = "/etc/hosts";
const BEGIN: &str = "# BEGIN Loquet";
const END: &str = "# END Loquet";

/// Tient la table de garde : le noyau ne laisse personne d'autre la vider ni la supprimer, et
/// l'efface avec ce programme. systemd arrête alors les liens.
///
/// `table` : sur une seule ligne, car `nft -i` lit une commande par ligne.
pub fn hold_guard(table: &Path) -> Result<(), Box<dyn Error>> {
    const LOADS_WITHIN: Duration = Duration::from_secs(10);

    let mut holder = Command::new("nft")
        .arg("-i")
        .env("HOME", "/nonexistent")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    // Gardé ouvert : `nft` s'arrête à la fin de son entrée.
    let mut commands = holder.stdin.take().expect("stdin is piped");
    commands.write_all(&fs::read(table)?)?;
    commands.flush()?;

    let start = Instant::now();
    while !is_guarded()? {
        if holder.try_wait()?.is_some() || start.elapsed() > LOADS_WITHIN {
            _ = holder.kill();
            return Err("nft did not load the guard table".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    tell_ready()?;
    Err(format!("the guard table is gone: {}", holder.wait()?).into())
}

fn is_guarded() -> io::Result<bool> {
    let table = Command::new("nft")
        .args(["list", "chain", "inet", "loquet_guard", "forward"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(table.success())
}

/// Lancé à chaque changement de nftables : remet la table de Loquet si elle a été effacée. En
/// attendant, la garde bloque tout sur les liens.
pub fn restore_firewall(table: &Path) -> Result<(), Box<dyn Error>> {
    let messages = systemd_socket()?;
    let mut buffer = [0; 1 << 16];
    loop {
        // Les messages d'abord : un changement pendant la suite relance la boucle.
        let mut has_changed = false;
        loop {
            match retry_on_intr(|| recv(&messages, &mut buffer, RecvFlags::DONTWAIT)) {
                // Des messages perdus sont aussi un changement.
                Ok(_) | Err(Errno::NOBUFS) => has_changed = true,
                Err(Errno::AGAIN) => break,
                Err(error) => return Err(error.into()),
            }
        }
        if !has_changed {
            return Ok(());
        }
        if filter::is_loaded()? || !is_firewall_active()? {
            continue;
        }
        eprintln!("another program removed the table of Loquet: loading it again");
        let table = table.to_str().ok_or("invalid path")?;
        if let Err(error) = run("nft", &["-f", table]) {
            // Les liens s'arrêtent avec lui.
            run("systemctl", &["stop", "--no-block", FIREWALL_UNIT])?;
            return Err(error.into());
        }
        // loquetd a pu changer les ouvertures pendant qu'elle manquait.
        run(
            "systemctl",
            &["start", "--no-block", "loquet-refresh.service"],
        )?;
    }
}

fn is_firewall_active() -> io::Result<bool> {
    let state = Command::new("systemctl")
        .args(["is-active", "--quiet", FIREWALL_UNIT])
        .status()?;
    Ok(state.success())
}

/// Recopie les noms de Loquet dans `/etc/hosts`, entre deux repères, ou les en retire. Le reste
/// du fichier n'est jamais touché.
pub fn merge_hosts(keep: bool) -> Result<(), Box<dyn Error>> {
    let names = match fs::read_to_string(HOSTS_FILE) {
        Ok(hosts) if keep => hosts,
        Err(error) if keep && error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
        _ => String::new(),
    };
    let names = names.rsplit_once("\n# Loquet\n").map_or("", |(_, n)| n);
    // Un lien symbolique reste un lien.
    let path = match fs::canonicalize(HOSTS) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        path => path?,
    };
    let known = fs::read_to_string(&path)?;
    let hosts = with_names(&known, names);
    if hosts == known {
        return Ok(());
    }

    let before = fs::metadata(&path)?;
    let temporary = path.with_extension("loquet-tmp");
    let mut file = File::create(&temporary)?;
    file.set_permissions(before.permissions())?;
    chown(&temporary, Some(before.uid()), Some(before.gid()))?;
    file.write_all(hosts.as_bytes())?;
    // Un fichier vide après une coupure de courant ferait perdre ceux du propriétaire.
    file.sync_all()?;
    fs::rename(temporary, &path)?;
    // Le nouveau fichier n'a pas l'étiquette de l'ancien, là où SELinux est actif.
    if Path::new("/sys/fs/selinux/enforce").exists() {
        _ = Command::new("restorecon").arg(&path).status();
    }
    Ok(())
}

fn with_names(hosts: &str, names: &str) -> String {
    let mut hosts = without_names(hosts);
    if !names.is_empty() {
        if !hosts.is_empty() && !hosts.ends_with('\n') {
            hosts.push('\n');
        }
        hosts += &format!("{BEGIN}\n{names}{END}\n");
    }
    hosts
}

/// Un fichier d'hôtes sans les noms que Loquet y a mis.
pub fn without_names(hosts: &str) -> String {
    let (mut kept, mut ours) = (String::new(), None);
    for line in hosts.split_inclusive('\n') {
        match line.trim_end() {
            // Un premier repère sans fin : ce qui le suit n'est pas forcément à Loquet.
            BEGIN => kept += &ours.replace(line.to_owned()).unwrap_or_default(),
            END if ours.is_some() => ours = None,
            _ => ours.as_mut().unwrap_or(&mut kept).push_str(line),
        }
    }
    kept + &ours.unwrap_or_default()
}

/// Ce que le propriétaire a écrit lui-même.
pub fn read_hosts(path: &Path) -> io::Result<String> {
    Ok(without_names(&fs::read_to_string(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = "127.0.0.1 localhost\n192.0.2.1 nas # à moi\n";

    #[test]
    fn names_come_and_go_without_touching_the_rest() {
        let merged = with_names(OWN, "10.90.0.3 tom\n");
        assert_eq!(
            merged,
            format!("{OWN}# BEGIN Loquet\n10.90.0.3 tom\n# END Loquet\n")
        );
        assert_eq!(with_names(&merged, "10.90.0.3 tom\n"), merged);
        assert_eq!(with_names(&merged, ""), OWN);
        // Une ligne ajoutée après, et un fichier sans fin de ligne.
        let edited = merged + "192.0.2.2 box";
        assert_eq!(
            with_names(&edited, "10.90.0.4 bob\n"),
            format!("{OWN}192.0.2.2 box\n# BEGIN Loquet\n10.90.0.4 bob\n# END Loquet\n")
        );
    }

    #[test]
    fn a_lost_mark_loses_no_line() {
        let broken = "# BEGIN Loquet\n192.0.2.1 nas\n";
        assert_eq!(without_names(broken), broken);
        let merged = with_names(broken, "10.90.0.3 tom\n");
        assert_eq!(without_names(&merged), broken);
        let alone = "# END Loquet\n192.0.2.1 nas\n";
        assert_eq!(without_names(alone), alone);
    }
}
