//! Les appareils des membres, tels qu'ils sont conservés, et leurs deux liens.

use std::{collections::BTreeMap, net::IpAddr};

use loquet::protocol::{Device, Group, LinkKind, Refusal, SharedDevice, TailscaleDevice};
use serde::{Deserialize, Serialize};

use crate::shared::is_same;

/// Les appareils d'un membre, par nom.
pub type Devices = BTreeMap<String, KeptDevice>;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(from = "Format")]
pub struct KeptDevice {
    /// Sur le lien WireGuard de chaque groupe.
    pub addresses: Vec<IpAddr>,
    /// Sans ses adresses, qui changent sans nous.
    tailscale: Option<TailscaleDevice>,
    /// Seulement avec deux liens.
    preferred: Option<LinkKind>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Format {
    /// Avant les appareils Tailscale.
    Addresses(Vec<IpAddr>),
    Device {
        addresses: Vec<IpAddr>,
        tailscale: Option<TailscaleDevice>,
        preferred: Option<LinkKind>,
    },
}

impl From<Format> for KeptDevice {
    fn from(format: Format) -> Self {
        match format {
            Format::Addresses(addresses) => Self {
                addresses,
                ..Self::default()
            },
            Format::Device {
                addresses,
                tailscale,
                preferred,
            } => Self {
                addresses,
                tailscale,
                preferred,
            },
        }
    }
}

impl KeptDevice {
    pub fn describe(&self, name: &str) -> Device {
        Device {
            name: name.to_owned(),
            addresses: self.addresses.clone(),
            tailscale: self.tailscale.clone(),
            preferred: self.preferred,
        }
    }

    /// `declared` : NixOS donne aussi des adresses WireGuard à cet appareil.
    pub fn add_addresses(&mut self, addresses: &[IpAddr], declared: bool) {
        // Un lien de plus ne doit pas changer où mène le nom.
        if self.tailscale.is_some() && self.addresses.is_empty() && !declared {
            self.preferred = Some(LinkKind::Tailscale);
        }
        for address in addresses {
            if !self.addresses.contains(address) {
                self.addresses.push(*address);
            }
        }
    }

    pub fn remove_addresses(&mut self, addresses: &[IpAddr]) -> Result<(), Refusal> {
        for address in addresses {
            let index = self.addresses.iter().position(|other| other == address);
            let index = index.ok_or(Refusal::UnknownAddress(*address))?;
            self.addresses.remove(index);
        }
        if self.addresses.is_empty() {
            self.preferred = None;
        }
        Ok(())
    }

    pub fn attach(&mut self, name: &str, shared: &SharedDevice) -> Result<(), Refusal> {
        match &self.tailscale {
            Some(tailscale) if !is_same(tailscale, shared) => {
                Err(Refusal::OtherAttachment(name.to_owned()))
            }
            _ => {
                self.tailscale = Some(TailscaleDevice {
                    id: shared.id.clone(),
                    account_id: shared.account_id,
                    addresses: Vec::new(),
                });
                Ok(())
            }
        }
    }

    pub fn detach(&mut self, name: &str) -> Result<(), Refusal> {
        self.preferred = None;
        let tailscale = self.tailscale.take();
        tailscale
            .map(drop)
            .ok_or_else(|| Refusal::LinkNotOnDevice(name.to_owned(), LinkKind::Tailscale))
    }

    /// `declared` : comme pour [`Self::add_addresses`].
    pub fn prefer(&mut self, name: &str, link: LinkKind, declared: bool) -> Result<(), Refusal> {
        let has_link = match link {
            LinkKind::Wireguard => declared || !self.addresses.is_empty(),
            LinkKind::Tailscale => self.tailscale.is_some(),
        };
        if !has_link {
            return Err(Refusal::LinkNotOnDevice(name.to_owned(), link));
        }
        self.preferred = Some(link);
        Ok(())
    }

    pub fn is_attached_to(&self, shared: &SharedDevice) -> bool {
        let tailscale = self.tailscale.as_ref();
        tailscale.is_some_and(|tailscale| is_same(tailscale, shared))
    }

    /// Un appareil sans aucun lien ne désigne plus rien.
    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty() && self.tailscale.is_none()
    }

    pub fn links(&self) -> impl Iterator<Item = LinkKind> {
        let wireguard = (!self.addresses.is_empty()).then_some(LinkKind::Wireguard);
        let tailscale = self.tailscale.as_ref().map(|_| LinkKind::Tailscale);
        wireguard.into_iter().chain(tailscale)
    }
}

/// Vrai si NixOS donne des adresses à cet appareil : c'est alors la même machine.
pub fn is_declared(permanent: &[Group], member: &str, device: &str) -> bool {
    let members = permanent.iter().flat_map(|group| &group.members);
    let mut devices = members
        .filter(|known| known.name == member)
        .flat_map(|known| &known.devices);
    devices.any(|known| known.name == device && !known.addresses.is_empty())
}
