//! Les groupes limités : créés en ligne de commande, conservés sur le disque.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Write},
    net::IpAddr,
    path::Path,
};

use loquet::protocol::{
    Access, Change, Device, Direction, Group, Member, Permission, PortRange, Ports, Protocol,
    Refusal, RemovedMember, Target, is_valid_name,
};
use serde::{Deserialize, Serialize};

use crate::imports::{Imported, ImportedLinks};

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Store {
    groups: BTreeMap<String, RestrictedGroup>,
    /// Les membres d'au moins un groupe, avec leurs appareils.
    members: BTreeMap<String, Devices>,
    /// Le numéro du prochain groupe créé.
    next_id: u64,
    #[serde(default)]
    links: ImportedLinks,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct RestrictedGroup {
    /// Distingue deux groupes qui ont porté le même nom.
    id: u64,
    members: BTreeMap<String, Allowed>,
    incoming: Ports,
    outgoing: Access,
    /// Le lien choisi par le propriétaire.
    #[serde(default)]
    link: Option<String>,
}

impl RestrictedGroup {
    /// Rien n'entre, et tout sort quand le groupe est actif.
    fn new(id: u64) -> Self {
        Self {
            id,
            members: BTreeMap::new(),
            incoming: Ports::default(),
            outgoing: Access::All,
            link: None,
        }
    }
}

/// Les appareils d'un membre, avec leurs adresses.
type Devices = BTreeMap<String, Vec<IpAddr>>;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Allowed {
    incoming: Ports,
    outgoing: Ports,
}

impl Store {
    pub fn load(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(content) => Ok(serde_json::from_slice(&content)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        replace_durably(path, &serde_json::to_vec(self)?)
    }

    pub fn links(&self) -> &ImportedLinks {
        &self.links
    }

    /// `only_link` : le lien des groupes qui n'en ont pas choisi, à garder pour eux.
    pub fn add_link(&mut self, name: String, link: Imported, only_link: Option<String>) {
        for group in self.groups.values_mut() {
            if group.link.is_none() {
                group.link.clone_from(&only_link);
            }
        }
        self.links.insert(name, link);
    }

    pub fn remove_link(&mut self, name: &str) {
        self.links.remove(name);
        for group in self.groups.values_mut() {
            group.link.take_if(|link| link == name);
        }
    }

    pub fn group_id(&self, name: &str) -> Option<u64> {
        self.groups.get(name).map(|group| group.id)
    }

    /// Les groupes au format de `status`.
    pub fn groups(&self) -> impl Iterator<Item = Group> {
        self.groups.iter().map(|(name, group)| Group {
            name: name.clone(),
            permanent: false,
            active: false,
            link: group.link.clone(),
            openings: Vec::new(),
            members: group
                .members
                .iter()
                .map(|(name, allowed)| Member {
                    name: name.clone(),
                    devices: self.devices(name),
                    incoming: allowed.incoming.clone(),
                    outgoing: allowed.outgoing.clone(),
                })
                .collect(),
            incoming: Access::Only(group.incoming.clone()),
            outgoing: group.outgoing.clone(),
        })
    }

    fn devices(&self, member: &str) -> Vec<Device> {
        self.members
            .get(member)
            .into_iter()
            .flatten()
            .map(|(name, addresses)| Device {
                name: name.clone(),
                addresses: addresses.clone(),
            })
            .collect()
    }

    /// Applique le changement, ou dit pourquoi il est impossible. En cas de refus,
    /// `self` est à jeter : il peut avoir été modifié en partie.
    ///
    /// `permanent` : les groupes de NixOS, que rien ne modifie.
    pub fn apply(
        &mut self,
        change: &Change,
        permanent: &[Group],
    ) -> Result<Vec<RemovedMember>, Refusal> {
        let mut removed = Vec::new();

        match change {
            Change::GroupAdd { group } => {
                self.check_free_name(group, permanent)?;
                self.groups
                    .insert(group.clone(), RestrictedGroup::new(self.next_id));
                self.next_id += 1;
            }
            Change::GroupRename { group, new_name } => {
                let renamed = self.take_group(group, permanent)?;
                self.check_free_name(new_name, permanent)?;
                self.groups.insert(new_name.clone(), renamed);
            }
            Change::GroupLink { group, link } => {
                self.group(group, permanent)?.link = Some(link.clone());
            }
            Change::GroupRemove { group } => {
                let members = self.take_group(group, permanent)?.members;
                removed = members
                    .into_keys()
                    .map(|name| self.forget_if_unused(name))
                    .collect();
            }
            Change::MemberAdd { group, member } => {
                check_name(member)?;
                let group = self.group(group, permanent)?;
                if group.members.contains_key(member) {
                    return Err(Refusal::AlreadyMember(member.clone()));
                }
                group.members.insert(member.clone(), Allowed::default());
                self.members.entry(member.clone()).or_default();
            }
            Change::MemberRemove { group, member } => {
                if self
                    .group(group, permanent)?
                    .members
                    .remove(member)
                    .is_none()
                {
                    return Err(Refusal::NotMember(member.clone()));
                }
                removed.push(self.forget_if_unused(member.clone()));
            }
            Change::DeviceAdd {
                member,
                device,
                addresses,
            } => {
                check_name(device)?;
                let known = self
                    .devices_mut(member, permanent)?
                    .entry(device.clone())
                    .or_default();
                for address in addresses {
                    if !known.contains(address) {
                        known.push(*address);
                    }
                }
            }
            Change::DeviceRemove {
                member,
                device,
                addresses,
            } => {
                let devices = self.devices_mut(member, permanent)?;
                let Some(known) = devices.get_mut(device) else {
                    return Err(Refusal::UnknownDevice(device.clone()));
                };
                for address in addresses {
                    let Some(index) = known.iter().position(|other| other == address) else {
                        return Err(Refusal::UnknownAddress(*address));
                    };
                    known.remove(index);
                }
                // Un appareil sans adresse ne désigne plus rien.
                if addresses.is_empty() || known.is_empty() {
                    devices.remove(device);
                }
            }
            Change::PermissionAdd(permission) => self.permit(permission, permanent)?,
            Change::PermissionRemove(permission) => self.forbid(permission, permanent)?,
        }
        Ok(removed)
    }

    fn check_free_name(&self, name: &str, permanent: &[Group]) -> Result<(), Refusal> {
        check_name(name)?;
        if self.groups.contains_key(name) || permanent.iter().any(|group| group.name == name) {
            return Err(Refusal::GroupExists(name.to_owned()));
        }
        Ok(())
    }

    /// Le groupe limité de ce nom. Cherché avant ceux de NixOS : s'ils ont le même
    /// nom après coup, le propriétaire peut encore renommer ou supprimer le sien.
    fn group(&mut self, name: &str, permanent: &[Group]) -> Result<&mut RestrictedGroup, Refusal> {
        self.groups
            .get_mut(name)
            .ok_or_else(|| unknown_group(name, permanent))
    }

    fn take_group(&mut self, name: &str, permanent: &[Group]) -> Result<RestrictedGroup, Refusal> {
        self.groups
            .remove(name)
            .ok_or_else(|| unknown_group(name, permanent))
    }

    fn devices_mut(&mut self, name: &str, permanent: &[Group]) -> Result<&mut Devices, Refusal> {
        self.members.get_mut(name).ok_or_else(|| {
            let mut members = permanent.iter().flat_map(|group| &group.members);
            if members.any(|member| member.name == name) {
                Refusal::PermanentMember(name.to_owned())
            } else {
                Refusal::UnknownMember(name.to_owned())
            }
        })
    }

    /// Après le retrait d'un groupe : un membre sans groupe disparaît, appareils compris.
    fn forget_if_unused(&mut self, name: String) -> RemovedMember {
        let still_in: Vec<String> = self
            .groups
            .iter()
            .filter(|(_, group)| group.members.contains_key(&name))
            .map(|(group, _)| group.clone())
            .collect();
        if still_in.is_empty() {
            self.members.remove(&name);
        }
        RemovedMember { name, still_in }
    }

    fn permit(&mut self, permission: &Permission, permanent: &[Group]) -> Result<(), Refusal> {
        let group = self.group(&permission.group, permanent)?;
        match &permission.target {
            Target::All => {
                if permission.member.is_some() || permission.direction != Direction::Outgoing {
                    return Err(Refusal::UnknownPermission);
                }
                group.outgoing = Access::All;
            }
            Target::Ports(protocol, range) => {
                let ports = match (&permission.member, permission.direction) {
                    (None, Direction::Incoming) => &mut group.incoming,
                    // Le premier port sortant remplace « tout ».
                    (None, Direction::Outgoing) => {
                        if group.outgoing == Access::All {
                            group.outgoing = Access::Only(Ports::default());
                        }
                        let Access::Only(ports) = &mut group.outgoing else {
                            unreachable!("just replaced")
                        };
                        ports
                    }
                    (Some(member), direction) => allowed(group, member, direction)?,
                };
                let ranges = ranges(ports, *protocol);
                if !ranges.contains(range) {
                    ranges.push(range.clone());
                }
            }
        }
        Ok(())
    }

    /// Retirer n'élargit jamais : sans son dernier port, le sortant n'est plus « tout ».
    fn forbid(&mut self, permission: &Permission, permanent: &[Group]) -> Result<(), Refusal> {
        let group = self.group(&permission.group, permanent)?;
        match &permission.target {
            Target::All => {
                let allows_all = permission.member.is_none()
                    && permission.direction == Direction::Outgoing
                    && group.outgoing == Access::All;
                if !allows_all {
                    return Err(Refusal::UnknownPermission);
                }
                group.outgoing = Access::Only(Ports::default());
            }
            Target::Ports(protocol, range) => {
                let ports = match (&permission.member, permission.direction) {
                    (None, Direction::Incoming) => &mut group.incoming,
                    (None, Direction::Outgoing) => match &mut group.outgoing {
                        Access::Only(ports) => ports,
                        Access::All => return Err(Refusal::UnknownPermission),
                    },
                    (Some(member), direction) => allowed(group, member, direction)?,
                };
                let ranges = ranges(ports, *protocol);
                let Some(index) = ranges.iter().position(|other| other == range) else {
                    return Err(Refusal::UnknownPermission);
                };
                ranges.remove(index);
            }
        }
        Ok(())
    }
}

/// Remplace le fichier d'un coup : une coupure de courant laisse l'ancien ou le nouveau.
pub fn replace_durably(path: &Path, content: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    let mut file = File::create(&temporary)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    // Le nouveau fichier est en place : échouer ici ferait annoncer un refus
    // pour un changement qui sera là au prochain démarrage.
    if let Some(directory) = path.parent()
        && let Err(error) = File::open(directory).and_then(|directory| directory.sync_all())
    {
        eprintln!("{}: {error}", directory.display());
    }
    Ok(())
}

fn check_name(name: &str) -> Result<(), Refusal> {
    if is_valid_name(name) {
        Ok(())
    } else {
        Err(Refusal::InvalidName(name.to_owned()))
    }
}

fn unknown_group(name: &str, permanent: &[Group]) -> Refusal {
    if permanent.iter().any(|group| group.name == name) {
        Refusal::PermanentGroup(name.to_owned())
    } else {
        Refusal::UnknownGroup(name.to_owned())
    }
}

fn allowed<'a>(
    group: &'a mut RestrictedGroup,
    member: &str,
    direction: Direction,
) -> Result<&'a mut Ports, Refusal> {
    let Some(allowed) = group.members.get_mut(member) else {
        return Err(Refusal::NotMember(member.to_owned()));
    };
    Ok(match direction {
        Direction::Incoming => &mut allowed.incoming,
        Direction::Outgoing => &mut allowed.outgoing,
    })
}

fn ranges(ports: &mut Ports, protocol: Protocol) -> &mut Vec<PortRange> {
    match protocol {
        Protocol::Tcp => &mut ports.tcp,
        Protocol::Udp => &mut ports.udp,
    }
}
