//! Mes PC, entre lesquels tout est ouvert : les appareils du compte Tailscale, et ceux que
//! NixOS déclare sur un lien WireGuard.
//!
//! Les seconds ne changent pas pendant l'exécution : leurs règles sont chargées avec celles
//! des groupes permanents, mais dans leurs propres chaînes. La liste des premiers est suivie par un service à part (`loquet-own-devices`), pour que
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

use loquet::protocol::{Access, Device, PortRange, Ports, Protocol};
use serde::{Deserialize, Serialize};

use crate::{
    Config,
    access::{Grant, Via},
    filter::{self, ACCEPT, RUNTIME_DIR},
    network::endpoint_address,
    ports::single,
    published,
    shared::Applied,
    signal_change, store,
    tailscale::{self, Changes},
};

/// La dernière liste connue, dans le même dossier que dans le module NixOS.
const SAVED: &str = "/var/lib/loquet/own-devices.json";

const CHAINS: [&str; 3] = ["own_devices_in", "own_devices_out", "own_devices_forward"];

/// Un appareil déclaré dans NixOS.
#[derive(Clone, Deserialize)]
pub struct DeclaredDevice {
    pub name: String,
    pub link: String,
    pub addresses: Vec<IpAddr>,
}

impl DeclaredDevice {
    pub fn has(&self, link: &str, address: &IpAddr) -> bool {
        self.link == link && self.addresses.contains(address)
    }
}

/// Tout, dans les deux sens, pour ceux que déclare NixOS.
pub fn grants(config: &Config) -> Vec<Grant> {
    let devices = config.own_devices.iter();
    devices
        .map(|device| Grant {
            via: Via::Wireguard(device.link.clone()),
            devices: device.addresses.clone(),
            attached: Vec::new(),
            incoming: Access::All,
            outgoing: Access::All,
            ping: true,
            stays_on_link: true,
            until: None,
        })
        .collect()
}

/// Le trafic chiffré de ces liens, quand il passe par celui d'un groupe permanent. Sans
/// cela, fermer ce groupe ou tout couper en urgence arrêterait aussi Mes PC.
pub fn carried(config: &Config) -> Vec<Grant> {
    let mut grants = Vec::new();
    let mut needed: Vec<&str> = Vec::new();
    needed.extend(config.own_devices.iter().map(|own| own.link.as_str()));
    let mut index = 0;
    while let Some(link) = needed.get(index).and_then(|name| config.links.get(*name)) {
        index += 1;
        let Some(server) = link.endpoint.as_deref().and_then(endpoint_address) else {
            continue;
        };
        for group in &config.groups {
            let members = group.members.iter();
            let mut addresses = members.flat_map(|m| &m.devices).flat_map(|d| &d.addresses);
            let Some(carrier) = &group.link else { continue };
            if !addresses.any(|address| *address == server.ip()) {
                continue;
            }
            grants.push(Grant {
                via: Via::Wireguard(carrier.clone()),
                devices: vec![server.ip()],
                attached: Vec::new(),
                incoming: Access::Only(Ports::default()),
                outgoing: Access::Only(single(
                    Protocol::Udp,
                    &PortRange {
                        from: server.port(),
                        to: server.port(),
                    },
                )),
                ping: false,
                // Déjà chiffré, il peut continuer par un autre tunnel qui a la même adresse.
                stays_on_link: false,
                until: None,
            });
            if !needed.contains(&carrier.as_str()) {
                needed.push(carrier);
            }
        }
    }
    grants
}

#[derive(Default, PartialEq, Serialize, Deserialize)]
pub struct OwnDevices {
    /// Les adresses de ce PC.
    pub pc: Vec<IpAddr>,
    /// Le nom que Tailscale donne à ce PC, en entier.
    #[serde(default)]
    pub pc_name: Option<String>,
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
            rules[2] += &published::exchange(&request, &reply, &origin);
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

/// Les appareils à montrer dans `status`. Rien si ce PC ne peut pas en avoir. Le même nom
/// désigne la même machine, jointe des deux façons.
pub fn status(config: &Config) -> Option<Vec<Device>> {
    if config.own_devices.is_empty() && config.tailscale.is_none() {
        return None;
    }
    let declared = config.own_devices.iter();
    let mut devices: Vec<Device> = declared
        .map(|device| Device {
            name: device.name.clone(),
            addresses: device.addresses.clone(),
            tailscale: None,
            preferred: None,
        })
        .collect();
    for device in on_tailscale(config) {
        let mut known = devices.iter_mut();
        match known.find(|known| known.name.eq_ignore_ascii_case(&device.name)) {
            Some(known) => known.addresses.extend(device.addresses),
            None => devices.push(device),
        }
    }
    Some(devices)
}

/// Ceux du compte Tailscale, s'il est là.
pub fn on_tailscale(config: &Config) -> Vec<Device> {
    if config.tailscale.is_none() {
        return Vec::new();
    }
    OwnDevices::load()
        .unwrap_or_else(|error| {
            eprintln!("{SAVED}: {error}");
            OwnDevices::default()
        })
        .devices
}
