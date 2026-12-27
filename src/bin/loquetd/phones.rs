//! Un téléphone que le serveur d'un lien connaît déjà : voir l'ADR 18.

use std::net::{IpAddr, Ipv4Addr};

use loquet::{
    protocol::{Change, PhoneRoute, Refusal},
    wireguard::{Key, are_neighbors},
};

use crate::{Service, State, imports, links::run};

/// Ce que `loquet` a lu dans son fichier, sans la clé privée.
pub struct Phone<'a> {
    pub member: &'a str,
    pub device: &'a str,
    pub group: &'a str,
    pub link: &'a str,
    pub server_key: &'a Key,
    pub key: &'a Key,
    pub address: Ipv4Addr,
}

impl Service {
    /// Rien n'est demandé au serveur, qui a déjà cette clé. Le refaire pour le même appareil ne
    /// change rien : cela remontre son QR code.
    pub fn add_phone(&self, state: &mut State, phone: &Phone) -> Result<PhoneRoute, Refusal> {
        let config = self.config(&state.store);
        let link = config.links.get(phone.link);
        let link = link.ok_or_else(|| Refusal::UnknownLink(phone.link.to_owned()))?;
        // Un relais ne connaît que les clés qu'on lui a présentées.
        if link.peers.is_some() || link.public_key != phone.server_key.to_string() {
            return Err(Refusal::OtherServer(phone.link.to_owned()));
        }
        let address = IpAddr::from(phone.address);
        let own_key = self.own_key(state, phone.link);
        if link.addresses.contains(&address) || own_key.as_ref() == Some(&phone.key.to_string()) {
            return Err(Refusal::OwnConfig(phone.link.to_owned()));
        }
        let mut own = link.addresses.iter().filter_map(|address| match address {
            IpAddr::V4(address) => Some(*address),
            IpAddr::V6(_) => None,
        });
        let pc_address = own.find(|own| are_neighbors(*own, phone.address));
        let pc_address = pc_address.ok_or(Refusal::TooFar(address))?;

        let mut is_known = false;
        for member in self.groups(&state.store).iter().flat_map(|g| &g.members) {
            for device in &member.devices {
                let has_it = device.addresses.contains(&address);
                let is_same = member.name == phone.member && device.name == phone.device;
                if has_it && !is_same {
                    return Err(Refusal::AddressTaken {
                        address,
                        member: member.name.clone(),
                        device: device.name.clone(),
                    });
                }
                if is_same && !has_it {
                    return Err(Refusal::DeviceExists(phone.device.to_owned()));
                }
                is_known |= has_it;
            }
        }
        self.add_to_group(state, phone.group, phone.link, phone.member)?;
        if !is_known {
            let change = Change::DeviceAdd {
                member: phone.member.to_owned(),
                device: phone.device.to_owned(),
                addresses: vec![address],
            };
            self.change(state, &change)?;
        }
        Ok(PhoneRoute {
            pc_address,
            page: self.config.member_page,
        })
    }

    /// La clé publique de ce PC sur ce lien. Un lien de NixOS, ou importé avant que Loquet ne la
    /// retienne, ne la donne que s'il est démarré.
    fn own_key(&self, state: &State, link: &str) -> Option<String> {
        let imported = state.store.links().get(link);
        let known = imported.and_then(imports::Imported::own_key);
        known.map(ToString::to_string).or_else(|| {
            let shown = run("wg", &["show", link, "public-key"]).ok()?;
            let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
            Some(shown.trim().to_owned())
        })
    }
}
