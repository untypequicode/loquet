//! Mes PC : les appareils du compte Tailscale, entre lesquels tout est ouvert.
//!
//! La liste est suivie par un service à part (`loquet-own-devices`), pour que
//! `loquetd` s'arrête quand il est inactif. Ses règles ont leurs propres chaînes,
//! que rien d'autre ne modifie : ni une ouverture, ni la coupure d'urgence.

use std::{
    error::Error,
    fmt::Write as _,
    fs::{self, DirBuilder},
    io,
    net::IpAddr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use loquet::protocol::Device;
use serde::{Deserialize, Serialize};

use crate::{
    filter::{self, RUNTIME_DIR},
    published,
    shared::Applied,
    signal_change, store,
    tailscale::{self, Changes},
};

/// La dernière liste connue, dans le même dossier que dans le module NixOS.
const SAVED: &str = "/var/lib/loquet/own-devices.json";

const CHAINS: [&str; 3] = ["own_devices_in", "own_devices_out", "own_devices_forward"];

const ACCEPT: &str = filter::ACCEPT_ON_TAILSCALE;

#[derive(Default, PartialEq, Serialize, Deserialize)]
pub struct OwnDevices {
    /// Les adresses de ce PC.
    pub pc: Vec<IpAddr>,
    pub devices: Vec<Device>,
}

impl OwnDevices {
    /// La dernière liste connue. Vide s'il n'y en a jamais eu.
    pub fn load() -> io::Result<Self> {
        match fs::read(SAVED) {
            Ok(content) => Ok(serde_json::from_slice(&content)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    fn names(&self) -> Vec<String> {
        self.devices.iter().map(|d| d.name.clone()).collect()
    }

    fn rules(&self) -> String {
        let devices: Vec<IpAddr> = self
            .devices
            .iter()
            .flat_map(|d| d.addresses.clone())
            .collect();
        let mut rules = CHAINS.map(|_| String::new());
        for family in ["ip", "ip6"] {
            let (Some(pc), Some(devices)) = (
                filter::addresses(&self.pc, family),
                filter::addresses(&devices, family),
            ) else {
                continue;
            };
            let request = format!("{family} saddr {devices}");
            let reply = format!("{family} daddr {devices}");
            _ = writeln!(rules[0], "{request} {family} daddr {pc} {ACCEPT}");
            _ = writeln!(rules[1], "{reply} {family} saddr {pc} {ACCEPT}");
            // La table n'y envoie que ce qui entre ou sort par Tailscale.
            let origin = format!("{family} daddr {pc}");
            rules[2] += &published::exchange(&request, &reply, &origin, ACCEPT);
        }
        let blocks = CHAINS.iter().zip(&rules);
        blocks
            .map(|(chain, rules)| filter::block(chain, rules))
            .collect()
    }

    fn apply(&self) -> io::Result<()> {
        let rules = self.rules();
        filter::replace_file(&rules_file(), rules.as_bytes())?;
        let flush: String = CHAINS
            .iter()
            .map(|chain| format!("flush chain inet loquet {chain}\n"))
            .collect();
        filter::load(&format!("{flush}table inet loquet {{\n{rules}}}\n"))?;
        // En dernier : un disque plein ne doit pas empêcher de retirer un appareil.
        store::replace_durably(Path::new(SAVED), &serde_json::to_vec(self)?)
    }
}

/// Inclus par la table de `nix/filter.nix`.
fn rules_file() -> PathBuf {
    Path::new(RUNTIME_DIR).join("own-devices.nft")
}

/// Avant le premier chargement du pare-feu depuis le démarrage : prépare les règles
/// de la dernière liste connue. Sans elles, tout reste bloqué.
pub fn restore() -> Result<(), Box<dyn Error>> {
    let file = rules_file();
    if file.exists() {
        return Ok(());
    }
    let own_devices = OwnDevices::load().map_err(|error| format!("{SAVED}: {error}"))?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(RUNTIME_DIR)?;
    filter::replace_file(&file, own_devices.rules().as_bytes())?;
    Ok(())
}

/// Suit les appareils du compte tant que `tailscaled` répond. Ensuite, systemd nous
/// relance, et la dernière liste reste en place.
pub fn follow() -> Result<(), Box<dyn Error>> {
    // Abonné avant la première lecture : aucun changement ne passe entre les deux.
    let mut changes = Changes::subscribe()?;
    let mut applied = None;
    let mut shared_applied = Applied::at_start();
    let mut names = OwnDevices::load().map(|saved| saved.names()).ok();
    loop {
        let (known, shared) = tailscale::devices()?.unzip();
        if known.is_some() && known != applied {
            known.iter().try_for_each(OwnDevices::apply)?;
            // Un nom de Mes PC l'emporte sur le même nom chez un membre.
            let new_names = known.as_ref().map(OwnDevices::names);
            if names != new_names {
                if let Err(error) = crate::refresh() {
                    eprintln!("cannot update the names: {error}");
                }
                names = new_names;
            }
            applied = known;
            signal_change();
        }
        // Après Mes PC : un appareil qui change de compte en est déjà sorti.
        shared_applied.follow(shared.unwrap_or_default())?;
        changes.wait()?;
    }
}

/// Les appareils à montrer dans `status`.
pub fn status() -> Vec<Device> {
    OwnDevices::load()
        .unwrap_or_else(|error| {
            eprintln!("{SAVED}: {error}");
            OwnDevices::default()
        })
        .devices
}
