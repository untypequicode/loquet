//! Les groupes limités : créés en ligne de commande, conservés sur le disque.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Write},
    net::IpAddr,
    path::Path,
};

use loquet::protocol::{
    Access, Change, Device, Direction, Group, LinkKind, Member, NameOwner, NameProblem, Permission,
    PortRange, Ports, Protocol, Refusal, RemovedMember, Service, Target, is_valid_name,
    is_valid_service_name,
};
use serde::{Deserialize, Serialize};

use crate::{
    devices::{Devices, KeptDevice, is_declared},
    imports::{Imported, ImportedLinks},
    ports::single,
    relays::Relay,
    services::Catalog,
    shared::Shared,
};

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Store {
    groups: BTreeMap<String, RestrictedGroup>,
    /// Les membres d'au moins un groupe, avec leurs appareils.
    members: BTreeMap<String, Devices>,
    /// Le numéro du prochain groupe créé.
    next_id: u64,
    /// Les services ajoutés au catalogue par le propriétaire.
    #[serde(default)]
    services: BTreeMap<String, Service>,
    /// Les services fournis avec Loquet dont le propriétaire a changé le marqueur.
    #[serde(default)]
    markers: BTreeMap<String, bool>,
    #[serde(default)]
    links: ImportedLinks,
    /// L'appareil principal de chaque membre qui en a un.
    #[serde(default)]
    primaries: BTreeMap<String, String>,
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

    /// Au démarrage : des groupes limités illisibles ne doivent pas bloquer le reste.
    pub fn load_or_empty(path: &Path) -> Self {
        Self::load(path).unwrap_or_else(|error| {
            eprintln!("{}: {error}", path.display());
            Self::default()
        })
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        replace_durably(path, &serde_json::to_vec(self)?)
    }

    pub fn links(&self) -> &ImportedLinks {
        &self.links
    }

    /// Permet d'y faire passer tout Internet. Retiré puis importé à nouveau, il faudra le
    /// redemander.
    pub fn approve_link(&mut self, name: &str) {
        if let Some(link) = self.links.get_mut(name) {
            link.approved = true;
        }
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

    /// Donne une autre adresse à ce PC sur un lien. `loquetd` le redémarre ensuite.
    pub fn move_link(&mut self, name: &str, address: IpAddr) {
        if let Some(link) = self.links.get_mut(name) {
            link.set_address(address);
        }
    }

    pub fn relays_mut(&mut self) -> impl Iterator<Item = (&String, &mut Relay)> {
        let links = self.links.iter_mut();
        links.filter_map(|(name, link)| Some((name, link.relay_mut()?)))
    }

    pub fn device_addresses(&self) -> BTreeSet<IpAddr> {
        let devices = self.members.values().flat_map(|devices| devices.values());
        devices
            .flat_map(|device| &device.addresses)
            .copied()
            .collect()
    }

    pub fn members_with(&self, suits: impl Fn(&IpAddr) -> bool) -> Vec<String> {
        let members = self.members.iter().filter(|(_, devices)| {
            let mut addresses = devices.values().flat_map(|device| &device.addresses);
            addresses.any(&suits)
        });
        members.map(|(name, _)| name.clone()).collect()
    }

    /// Chaque groupe, avec chacun de ses membres.
    pub fn member_names(&self) -> BTreeSet<(String, String)> {
        let groups = self.groups.iter();
        let names = groups.flat_map(|(group, content)| {
            let members = content.members.keys();
            members.map(|member| (group.clone(), member.clone()))
        });
        names.collect()
    }

    pub fn forget_member_without_device(&mut self, group: &str, member: &str) {
        if self.members.get(member).is_some_and(Devices::is_empty)
            && let Some(group) = self.groups.get_mut(group)
        {
            group.members.remove(member);
            self.forget_if_unused(member.to_owned());
        }
    }

    pub fn primary(&self, member: &str) -> Option<&String> {
        self.primaries.get(member)
    }

    pub fn set_primary(&mut self, member: String, device: String) {
        self.primaries.insert(member, device);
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
            sensitive: Vec::new(),
            sensitive_permissions: Vec::new(),
        })
    }

    /// Le catalogue complet, à partir des services que rien ne modifie ici.
    pub fn catalog(&self, fixed: &Catalog) -> Catalog {
        fixed.with_owner(&self.services, &self.markers)
    }

    fn devices(&self, member: &str) -> Vec<Device> {
        self.members
            .get(member)
            .into_iter()
            .flatten()
            .map(|(name, device)| device.describe(name))
            .collect()
    }

    /// Applique le changement, ou dit pourquoi il est impossible. En cas de refus,
    /// `self` est à jeter : il peut avoir été modifié en partie.
    ///
    /// `permanent` et `fixed` : les groupes de NixOS, et les services de NixOS et de
    /// Loquet, que rien ne modifie.
    pub fn apply(
        &mut self,
        change: &Change,
        permanent: &[Group],
        fixed: &Catalog,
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
                // Exporté dans NixOS, le groupe garde ses membres : pas de rappel.
                let mut exported = permanent.iter().filter(|other| other.name == *group);
                let kept = exported.next().map_or(&[][..], |group| &group.members);
                removed = members
                    .into_keys()
                    .map(|name| self.forget_if_unused(name))
                    .filter(|removed| !kept.iter().any(|member| member.name == removed.name))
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
                self.devices_mut(member, permanent)?
                    .entry(device.clone())
                    .or_default()
                    .add_addresses(addresses, is_declared(permanent, member, device));
            }
            Change::DeviceRemove {
                member,
                device,
                addresses,
            } => {
                let known = self.device_mut(member, device, permanent)?;
                known.remove_addresses(addresses)?;
                if addresses.is_empty() || known.is_empty() {
                    self.forget_device(member, device);
                }
            }
            Change::DeviceAttach {
                member,
                device,
                shared,
            } => {
                check_name(device)?;
                let list = Shared::load();
                let shared = list.find(shared)?;
                for (owner, devices) in &self.members {
                    let mut others = devices.iter().filter(|(name, _)| {
                        // Le même appareil deux fois aurait les autorisations des deux.
                        (owner, *name) != (member, device)
                    });
                    if let Some((name, _)) = others.find(|(_, other)| other.is_attached_to(shared))
                    {
                        return Err(Refusal::AttachedElsewhere {
                            member: owner.clone(),
                            device: name.clone(),
                        });
                    }
                }
                self.devices_mut(member, permanent)?
                    .entry(device.clone())
                    .or_default()
                    .attach(device, shared)?;
            }
            Change::DeviceDetach { member, device } => {
                let known = self.device_mut(member, device, permanent)?;
                known.detach(device)?;
                if known.is_empty() {
                    self.forget_device(member, device);
                }
            }
            Change::DevicePrefer {
                member,
                device,
                link,
            } => {
                let declared = is_declared(permanent, member, device);
                self.device_mut(member, device, permanent)?
                    .prefer(device, *link, declared)?;
            }
            Change::DeviceRename {
                member,
                device,
                new_name,
            } => {
                check_name(new_name)?;
                let devices = self.devices_mut(member, permanent)?;
                let Some(renamed) = devices.remove(device) else {
                    return Err(Refusal::UnknownDevice(device.clone()));
                };
                if devices.contains_key(new_name) {
                    let owner = NameOwner::Device {
                        member: member.clone(),
                        device: new_name.clone(),
                    };
                    let taken = NameProblem::Taken(new_name.clone(), owner);
                    return Err(Refusal::NameUnavailable(new_name.clone(), taken));
                }
                devices.insert(new_name.clone(), renamed);
                if self.primary(member) == Some(device) {
                    self.set_primary(member.clone(), new_name.clone());
                }
            }
            Change::MemberPrimary { member, device } => {
                if !self.devices_mut(member, permanent)?.contains_key(device) {
                    return Err(Refusal::UnknownDevice(device.clone()));
                }
                self.set_primary(member.clone(), device.clone());
            }
            Change::PermissionAdd(permission) => {
                let ports = self.catalog(fixed).select(permission)?;
                self.permit(permission, &ports, permanent)?;
            }
            Change::PermissionRemove(permission) => {
                // Un service disparu de la config NixOS doit pouvoir être retiré.
                let ports = match &permission.target {
                    Target::Service(name) => Ports {
                        services: vec![reference(name)],
                        ..Ports::default()
                    },
                    _ => self.catalog(fixed).select(permission)?,
                };
                self.forbid(permission, &ports, permanent)?;
            }
            Change::ServiceAdd {
                service,
                ports,
                except,
            } => {
                if !is_valid_service_name(service) {
                    return Err(Refusal::InvalidName(service.clone()));
                }
                fixed.check_not_fixed(service)?;
                let catalog = self.catalog(fixed);
                let known = self.services.entry(service.clone()).or_default();
                known.name.clone_from(service);
                for (protocol, range) in ports {
                    let added = catalog.exclude(&single(*protocol, range), except)?;
                    add(&mut known.tcp, &added.tcp);
                    add(&mut known.udp, &added.udp);
                }
            }
            Change::ServiceRemove { service, ports } => {
                self.remove_service(service, ports, fixed)?;
            }
            Change::ServiceMark { service, sensitive } => {
                fixed.check_not_in_nixos(service)?;
                if fixed.get(service).is_some() {
                    self.markers.insert(service.clone(), *sensitive);
                } else if let Some(known) = self.services.get_mut(service) {
                    known.sensitive = *sensitive;
                } else {
                    return Err(Refusal::UnknownService(service.clone()));
                }
            }
        }
        Ok(removed)
    }

    fn remove_service(
        &mut self,
        name: &str,
        ports: &[(Protocol, PortRange)],
        fixed: &Catalog,
    ) -> Result<(), Refusal> {
        let Some(known) = self.services.get_mut(name) else {
            fixed.check_not_fixed(name)?;
            return Err(Refusal::UnknownService(name.to_owned()));
        };
        for (protocol, range) in ports {
            let ranges = match protocol {
                Protocol::Tcp => &mut known.tcp,
                Protocol::Udp => &mut known.udp,
            };
            if !remove(ranges, std::slice::from_ref(range)) {
                return Err(Refusal::UnknownPort(range.clone()));
            }
        }
        if !ports.is_empty() && !(known.tcp.is_empty() && known.udp.is_empty()) {
            return Ok(());
        }
        // Un autre service créé sous ce nom hériterait des autorisations.
        let uses = |ports: &Ports| ports.services.iter().any(|service| service.name == name);
        let groups: Vec<String> = self
            .groups
            .iter()
            .filter(|(_, group)| {
                let mut members = group.members.values();
                uses(&group.incoming)
                    || matches!(&group.outgoing, Access::Only(ports) if uses(ports))
                    || members.any(|member| uses(&member.incoming) || uses(&member.outgoing))
            })
            .map(|(group, _)| group.clone())
            .collect();
        // Sauf si NixOS a repris ce nom : les autorisations désignent alors le sien.
        if !groups.is_empty() && fixed.get(name).is_none() {
            return Err(Refusal::ServiceInUse(groups));
        }
        self.services.remove(name);
        Ok(())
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

    fn device_mut(
        &mut self,
        member: &str,
        device: &str,
        permanent: &[Group],
    ) -> Result<&mut KeptDevice, Refusal> {
        self.devices_mut(member, permanent)?
            .get_mut(device)
            .ok_or_else(|| Refusal::UnknownDevice(device.to_owned()))
    }

    fn forget_device(&mut self, member: &str, device: &str) {
        if let Some(devices) = self.members.get_mut(member) {
            devices.remove(device);
        }
        if self.primary(member).is_some_and(|name| name == device) {
            self.primaries.remove(member);
        }
    }

    /// Après le retrait d'un groupe : un membre sans groupe disparaît, appareils compris.
    fn forget_if_unused(&mut self, name: String) -> RemovedMember {
        let still_in: Vec<String> = self
            .groups
            .iter()
            .filter(|(_, group)| group.members.contains_key(&name))
            .map(|(group, _)| group.clone())
            .collect();
        let devices = self.members.get(&name).into_iter().flatten();
        let links = [LinkKind::Wireguard, LinkKind::Tailscale];
        let links = links
            .into_iter()
            .filter(|link| {
                devices
                    .clone()
                    .any(|(_, device)| device.links().any(|l| l == *link))
            })
            .collect();
        let mut addresses = devices.flat_map(|(_, device)| &device.addresses);
        let relay = addresses.any(|address| self.is_on_relay(address));
        if still_in.is_empty() {
            self.members.remove(&name);
            self.primaries.remove(&name);
        }
        RemovedMember {
            name,
            still_in,
            links,
            relay,
        }
    }

    fn permit(
        &mut self,
        permission: &Permission,
        added: &Ports,
        permanent: &[Group],
    ) -> Result<(), Refusal> {
        let group = self.group(&permission.group, permanent)?;
        if permission.target == Target::All {
            if permission.member.is_some() || permission.direction != Direction::Outgoing {
                return Err(Refusal::UnknownPermission);
            }
            group.outgoing = Access::All;
            return Ok(());
        }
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
        add(&mut ports.tcp, &added.tcp);
        add(&mut ports.udp, &added.udp);
        add(&mut ports.services, &added.services);
        Ok(())
    }

    /// Retirer n'élargit jamais : sans son dernier port, le sortant n'est plus « tout ».
    fn forbid(
        &mut self,
        permission: &Permission,
        removed: &Ports,
        permanent: &[Group],
    ) -> Result<(), Refusal> {
        let group = self.group(&permission.group, permanent)?;
        if permission.target == Target::All {
            let allows_all = permission.member.is_none()
                && permission.direction == Direction::Outgoing
                && group.outgoing == Access::All;
            if !allows_all {
                return Err(Refusal::UnknownPermission);
            }
            group.outgoing = Access::Only(Ports::default());
            return Ok(());
        }
        let ports = match (&permission.member, permission.direction) {
            (None, Direction::Incoming) => &mut group.incoming,
            (None, Direction::Outgoing) => match &mut group.outgoing {
                Access::Only(ports) => ports,
                Access::All => return Err(Refusal::UnknownPermission),
            },
            (Some(member), direction) => allowed(group, member, direction)?,
        };
        let found = remove(&mut ports.tcp, &removed.tcp)
            && remove(&mut ports.udp, &removed.udp)
            && remove(&mut ports.services, &removed.services);
        if found {
            Ok(())
        } else {
            Err(Refusal::UnknownPermission)
        }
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

/// Un service tel que l'écrit une autorisation : son nom seul. Ses ports viennent
/// toujours du catalogue du moment.
pub fn reference(name: &str) -> Service {
    Service {
        name: name.to_owned(),
        ..Service::default()
    }
}

fn add<T: Clone + PartialEq>(items: &mut Vec<T>, added: &[T]) {
    for item in added {
        if !items.contains(item) {
            items.push(item.clone());
        }
    }
}

/// Faux s'il en manque un.
fn remove<T: PartialEq>(items: &mut Vec<T>, removed: &[T]) -> bool {
    removed.iter().all(|item| {
        let index = items.iter().position(|other| other == item);
        index.map(|index| items.remove(index)).is_some()
    })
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
