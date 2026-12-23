//! Les appareils d'autres comptes que Tailscale montre à ce PC, et qui peuvent devenir
//! ceux d'un membre.
//!
//! `loquet-own-devices` tient la liste, `loquetd` la lit. Elle ne survit ni à ce service,
//! ni à un redémarrage : sans nouvelles de `tailscaled`, ces appareils sont bloqués.

use std::{
    error::Error,
    fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
};

use loquet::protocol::{Device, Group, Refusal, SharedDevice, TailscaleDevice};
use serde::{Deserialize, Serialize};

use crate::filter::{RUNTIME_DIR, replace_file};

#[derive(Default, PartialEq, Serialize, Deserialize)]
pub struct Shared {
    /// Les adresses de ce PC.
    pub pc: Vec<IpAddr>,
    pub devices: Vec<SharedDevice>,
}

fn list_file() -> PathBuf {
    Path::new(RUNTIME_DIR).join("shared-devices.json")
}

impl Shared {
    /// Vide dans le doute : rien ne passe alors.
    pub fn load() -> Self {
        let list = fs::read(list_file()).and_then(|list| Ok(serde_json::from_slice(&list)?));
        list.unwrap_or_else(|error: io::Error| {
            if error.kind() != io::ErrorKind::NotFound {
                eprintln!("cannot read the shared devices, they are blocked: {error}");
            }
            Self::default()
        })
    }

    /// Donne leurs adresses du moment aux appareils associés. Un appareil que Tailscale
    /// ne montre plus, ou qu'un autre compte partage, n'en a aucune.
    pub fn fill(&self, groups: &mut [Group]) {
        for tailscale in attached(groups) {
            let mut shared = self.devices.iter();
            tailscale.addresses = shared
                .find(|shared| is_same(tailscale, shared))
                .map(|shared| shared.addresses.clone())
                .unwrap_or_default();
        }
    }

    pub fn unattached(self, groups: &mut [Group]) -> Vec<SharedDevice> {
        let mut devices = self.devices;
        for tailscale in attached(groups) {
            devices.retain(|shared| !is_same(tailscale, shared));
        }
        devices
    }

    /// Cherche par numéro, nom ou adresse. Un nom est choisi par son propriétaire : au
    /// moindre doute, rien n'est choisi.
    pub fn find(&self, word: &str) -> Result<&SharedDevice, Refusal> {
        let address = word.parse::<IpAddr>().ok();
        let mut found = self.devices.iter().filter(|shared| {
            shared.id == word
                || shared.name == word
                || address.is_some_and(|address| shared.addresses.contains(&address))
        });
        match (found.next(), found.next()) {
            (Some(shared), None) => Ok(shared),
            (None, _) => Err(Refusal::UnknownShared(word.to_owned())),
            (Some(_), Some(_)) => Err(Refusal::AmbiguousShared(word.to_owned())),
        }
    }
}

fn attached(groups: &mut [Group]) -> impl Iterator<Item = &mut TailscaleDevice> {
    let members = groups.iter_mut().flat_map(|group| &mut group.members);
    let devices = members.flat_map(|member| &mut member.devices);
    devices.filter_map(|device| device.tailscale.as_mut())
}

pub fn is_same(tailscale: &TailscaleDevice, shared: &SharedDevice) -> bool {
    tailscale.id == shared.id && tailscale.account_id == shared.account_id
}

pub fn has_tailscale(group: &Group) -> bool {
    let mut devices = group.members.iter().flat_map(|member| &member.devices);
    devices.any(|device: &Device| device.tailscale.is_some())
}

/// Ce que `loquetd` a déjà pris en compte. Inconnu si un service précédent a laissé une
/// liste, qu'il n'a peut-être pas pu annoncer.
pub struct Applied(Option<Shared>);

impl Applied {
    pub fn at_start() -> Self {
        Self((!list_file().exists()).then(Shared::default))
    }

    /// Une erreur doit arrêter le service : [`withdraw`] bloque alors ces appareils.
    pub fn follow(&mut self, shared: Shared) -> Result<(), Box<dyn Error>> {
        if self.0.as_ref() != Some(&shared) {
            replace_file(&list_file(), &serde_json::to_vec(&shared)?)?;
            crate::refresh()?;
            self.0 = Some(shared);
        }
        Ok(())
    }
}

/// Quand le suivi s'arrête, même brutalement. Le fichier ne disparaît qu'une fois
/// l'accès retiré : sinon, le prochain suivi ne saurait pas qu'il reste à le faire.
pub fn withdraw() -> Result<(), Box<dyn Error>> {
    let file = list_file();
    if file.exists() {
        replace_file(&file, &serde_json::to_vec(&Shared::default())?)?;
        crate::refresh()?;
        fs::remove_file(file)?;
    }
    Ok(())
}
