//! L'état donné par `loquetd`, prêt à afficher. Rien n'est décidé ici : les accès
//! sensibles et les refus viennent de `loquetd`.

use loquet::protocol::{
    Access, AwayLink, CatalogEntry, Device, Direction, FullTunnel, Group, LinkInfo, Member, Name,
    Opening, Origin, Ports, Reach, Recipient, RelayInfo, Scope, Share, SharedDevice, Status,
    Target,
};

use super::text::{Texts, fill};

/// Tout ce que `loquetd` dit.
pub struct Known {
    pub status: Status,
    pub services: Vec<CatalogEntry>,
    pub links: Vec<LinkInfo>,
    pub relays: Vec<RelayInfo>,
}

pub struct Board {
    pub lockdown: bool,
    pub entries: Vec<Entry>,
    /// `(membre, explication)`
    pub conflicts: Vec<(String, String)>,
    pub names: Vec<Name>,
    /// Ceux du propriétaire, puis de NixOS, puis de Loquet.
    pub services: Vec<CatalogEntry>,
    /// Les liens importés, puis ceux de NixOS.
    pub links: Vec<LinkInfo>,
    /// Ceux qui ne tournent que loin d'un réseau connu.
    pub away: Vec<AwayLink>,
    /// Les relais rejoints avec un code.
    pub relays: Vec<RelayInfo>,
    /// Ceux d'autres comptes Tailscale, qui ne sont à aucun membre.
    pub shared: Vec<SharedDevice>,
    pub shares: Vec<Share>,
    /// Le tunnel complet en cours.
    pub tunnel: Option<FullTunnel>,
}

pub struct Entry {
    /// Mes PC : toujours ouvert, même pendant une coupure.
    pub is_own: bool,
    pub group: Group,
    pub permissions: Vec<Permission>,
    /// Un groupe permanent qui n'a pas été fermé.
    pub always_open: bool,
    /// Un groupe limité que NixOS déclare aussi, par exemple après un export.
    pub also_in_nixos: bool,
}

pub struct Permission {
    /// Ce que l'ouvrir seule demande.
    pub scope: Scope,
    /// Les ports d'un service.
    pub ports: String,
    /// Les services sensibles qu'elle laisse joindre.
    pub sensitive: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum State {
    Cut,
    Open,
    Partly,
    Off,
}

impl Board {
    pub fn new(known: Known, messages: &crate::Messages) -> Self {
        let Known {
            status,
            mut services,
            mut links,
            relays,
        } = known;
        services.sort_by_key(|entry| match entry.origin {
            Origin::Owner => 0,
            Origin::Nixos => 1,
            Origin::Builtin => 2,
        });
        links.sort_by_key(|link| link.in_nixos);
        let own = status.own_devices.into_iter();
        let own = own.map(|devices| Entry {
            is_own: true,
            ..Entry::new(own_group(devices, messages))
        });
        let permanent = status.groups.iter().filter(|group| group.permanent);
        let permanent: Vec<String> = permanent.map(|group| group.name.clone()).collect();
        let groups = status.groups.into_iter().map(|group| Entry {
            also_in_nixos: !group.permanent && permanent.contains(&group.name),
            ..Entry::new(group)
        });
        Self {
            lockdown: status.lockdown,
            entries: own.chain(groups).collect(),
            conflicts: status
                .conflicts
                .iter()
                .map(|conflict| (conflict.member.clone(), messages.conflict(conflict)))
                .collect(),
            names: status.names,
            shared: status.shared_devices,
            shares: status.shares,
            tunnel: status.full_tunnel,
            away: status.away_links,
            services,
            links,
            relays,
        }
    }

    /// Les liens qui peuvent servir de tunnel complet.
    pub fn tunnels(&self) -> impl Iterator<Item = &LinkInfo> {
        self.links.iter().filter(|link| link.full_tunnel.is_some())
    }

    /// Les membres dont les appareils se gèrent ici.
    pub fn own_members(&self) -> Vec<String> {
        let entries = self.entries.iter();
        members_of(entries.filter(|entry| !entry.is_own && !entry.group.permanent))
    }

    /// Les noms de tous les membres, qu'ils viennent de Loquet ou de NixOS.
    pub fn members(&self) -> Vec<String> {
        members_of(self.entries.iter().filter(|entry| !entry.is_own))
    }

    /// Avec qui partager : les membres, les groupes, puis Mes PC, tous ou un seul.
    pub fn recipients(&self) -> Vec<Recipient> {
        let (own, groups): (Vec<_>, Vec<_>) = self.entries.iter().partition(|entry| entry.is_own);
        let mut names: Vec<&String> = groups.iter().map(|entry| &entry.group.name).collect();
        // Celui de NixOS et celui d'ici peuvent porter le même nom.
        names.dedup();
        let members = self.members().into_iter().map(Recipient::Member);
        let groups = names.into_iter().cloned().map(Recipient::Group);
        let own = own.iter().flat_map(|entry| {
            let mut devices = members_of(std::iter::once(*entry));
            // Seul, il est déjà tout Mes PC.
            if devices.len() < 2 {
                devices.clear();
            }
            let devices = devices.into_iter().map(Recipient::OwnDevice);
            std::iter::once(Recipient::OwnDevices).chain(devices)
        });
        members.chain(groups).chain(own).collect()
    }

    /// Retire ce temps aux ouvertures et aux partages. Vrai si l'un d'eux vient de se terminer.
    pub fn elapse(&mut self, seconds: u64) -> bool {
        let mut ended = false;
        self.shares.retain_mut(|share| {
            share.seconds_left = share.seconds_left.saturating_sub(seconds);
            ended |= share.seconds_left == 0;
            share.seconds_left > 0
        });
        for entry in &mut self.entries {
            entry.group.openings.retain_mut(|opening| {
                let Some(left) = &mut opening.seconds_left else {
                    return true;
                };
                *left = left.saturating_sub(seconds);
                ended |= *left == 0;
                *left > 0
            });
        }
        ended
    }

    pub fn is_counting(&self) -> bool {
        let mut openings = self.entries.iter().flat_map(|entry| &entry.group.openings);
        !self.shares.is_empty() || openings.any(|opening| opening.seconds_left.is_some())
    }

    /// Avant même le prochain état, plus rien n'est ouvert.
    pub fn cut(&mut self) {
        self.lockdown = true;
        for entry in &mut self.entries {
            entry.group.openings.clear();
        }
        for share in &mut self.shares {
            share.active = share.with.is_own();
        }
    }
}

fn members_of<'a>(entries: impl Iterator<Item = &'a Entry>) -> Vec<String> {
    let mut names: Vec<String> = entries
        .flat_map(|entry| &entry.group.members)
        .map(|member| member.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

impl Entry {
    fn new(group: Group) -> Self {
        let permissions = group.permissions().into_iter().map(|scope| Permission {
            ports: service_ports(&group, &scope),
            sensitive: group
                .sensitive_permissions
                .iter()
                .find(|permission| permission.scope == scope)
                .map(|permission| permission.services.clone())
                .unwrap_or_default(),
            scope,
        });
        Self {
            is_own: false,
            also_in_nixos: false,
            permissions: permissions.collect(),
            always_open: group.permanent && group.active && group.openings.is_empty(),
            group,
        }
    }

    pub fn state(&self, lockdown: bool) -> State {
        if self.is_own {
            State::Open
        } else if lockdown {
            State::Cut
        } else if self.always_open || self.whole().is_some() {
            State::Open
        } else if self.group.openings.is_empty() {
            State::Off
        } else {
            State::Partly
        }
    }

    /// L'ouverture du groupe entier.
    pub fn whole(&self) -> Option<&Opening> {
        let mut openings = self.group.openings.iter();
        openings.find(|opening| opening.scope == Scope::default())
    }

    pub fn opening(&self, id: u64) -> Option<&Opening> {
        self.group.openings.iter().find(|opening| opening.id == id)
    }

    /// L'ouverture d'exactement cette partie, si elle a une fin à repousser.
    pub fn extendable(&self, scope: &Scope) -> Option<&Opening> {
        let mut openings = self.group.openings.iter();
        openings.find(|opening| opening.scope == *scope && opening.seconds_left.is_some())
    }

    /// Combien de lignes le détail permet de choisir : les membres, puis les
    /// autorisations.
    pub fn rows(&self) -> usize {
        self.group.members.len() + self.permissions.len()
    }

    pub fn scope_at(&self, row: usize) -> Scope {
        match self.group.members.get(row) {
            Some(member) => Scope {
                member: Some(member.name.clone()),
                permission: None,
            },
            None => self
                .permissions
                .get(row - self.group.members.len())
                .map(|permission| permission.scope.clone())
                .unwrap_or_default(),
        }
    }

    /// Les autorisations qu'on peut ouvrir seules pour ce membre, ou pour tous.
    pub fn choices(&self, member: Option<&str>) -> Vec<&Permission> {
        self.permissions
            .iter()
            .filter(|permission| {
                let own = permission.scope.member.as_deref();
                own.is_none() || own == member
            })
            .collect()
    }

    /// Les autorisations que cette partie du groupe contient.
    pub fn within<'a>(&'a self, scope: &Scope) -> impl Iterator<Item = &'a Permission> {
        self.permissions
            .iter()
            .filter(|permission| overlaps(scope, &permission.scope))
    }

    /// Les services sensibles qu'ouvrirait cette partie du groupe.
    pub fn sensitive(&self, scope: &Scope) -> Vec<&str> {
        let mut names: Vec<&str> = Vec::new();
        for name in self.within(scope).flat_map(|p| &p.sensitive) {
            if !names.contains(&name.as_str()) {
                names.push(name);
            }
        }
        names
    }

    fn openings_for(&self, scope: &Scope) -> (bool, bool) {
        let openings = &self.group.openings;
        (
            openings.iter().any(|o| contains(&o.scope, scope)),
            openings.iter().any(|o| overlaps(&o.scope, scope)),
        )
    }

    /// Ce que cette autorisation laisse passer en ce moment, pour au moins un membre.
    pub fn permission_state(&self, permission: &Permission, lockdown: bool) -> State {
        match self.state(lockdown) {
            State::Partly => match self.openings_for(&permission.scope) {
                (true, _) => State::Open,
                (false, true) => State::Partly,
                (false, false) => State::Off,
            },
            state => state,
        }
    }
}

/// Mes PC, sous la forme d'un groupe dont chaque appareil est un membre.
fn own_group(devices: Vec<Device>, messages: &crate::Messages) -> Group {
    let member = |device: Device| Member {
        name: device.name.clone(),
        devices: vec![device],
        incoming: Ports::default(),
        outgoing: Ports::default(),
    };
    Group {
        name: messages.tui.own_devices.to_owned(),
        permanent: false,
        active: true,
        link: None,
        openings: Vec::new(),
        members: devices.into_iter().map(member).collect(),
        incoming: Access::All,
        outgoing: Access::All,
        sensitive: Vec::new(),
        sensitive_permissions: Vec::new(),
    }
}

/// Vrai si ouvrir `outer` ouvre aussi tout `inner`.
fn contains(outer: &Scope, inner: &Scope) -> bool {
    let member = outer.member.is_none() || outer.member == inner.member;
    let permission = match (&outer.permission, &inner.permission) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(outer), Some(inner)) => {
            outer.direction == inner.direction
                && match (&outer.target, &inner.target) {
                    (Target::All, _) => true,
                    (Target::Ports(a, outer), Target::Ports(b, inner)) => {
                        a == b && outer.contains(inner)
                    }
                    (outer, inner) => outer == inner,
                }
        }
    };
    member && permission
}

/// Vrai si les deux parties ont quelque chose en commun.
fn overlaps(a: &Scope, b: &Scope) -> bool {
    let member = a.member.is_none() || b.member.is_none() || a.member == b.member;
    let permission = match (&a.permission, &b.permission) {
        (Some(a), Some(b)) => {
            a.direction == b.direction
                && match (&a.target, &b.target) {
                    (Target::All, _) | (_, Target::All) => true,
                    (Target::Ports(a, range), Target::Ports(b, other)) => {
                        a == b && range.overlaps(other)
                    }
                    (a, b) => a == b,
                }
        }
        _ => true,
    };
    member && permission
}

fn service_ports(group: &Group, scope: &Scope) -> String {
    let Some(Reach {
        target: Target::Service(name),
        ..
    }) = &scope.permission
    else {
        return String::new();
    };
    let shared = [&group.incoming, &group.outgoing]
        .into_iter()
        .filter_map(|access| match access {
            Access::Only(ports) => Some(ports),
            Access::All => None,
        });
    let own = group
        .members
        .iter()
        .flat_map(|m| [&m.incoming, &m.outgoing]);
    shared
        .chain(own)
        .flat_map(|ports| &ports.services)
        .find(|service| service.name == *name)
        .map(|service| crate::describe_ranges(&service.tcp, &service.udp).join(", "))
        .unwrap_or_default()
}

/// Le nom d'une autorisation, sans son sens.
pub fn target_name(target: &Target, everything: &str) -> String {
    match target {
        Target::All => everything.to_owned(),
        Target::Ports(protocol, range) => format!("{protocol} {range}"),
        Target::Service(name) => name.clone(),
    }
}

/// Le nom d'une autorisation dans une phrase.
pub fn reach_name(reach: &Reach, messages: &crate::Messages) -> String {
    let name = target_name(&reach.target, messages.everything);
    match reach.direction {
        Direction::Incoming => name,
        Direction::Outgoing => fill(messages.tui.as_outgoing, &[&name]),
    }
}

/// « Hugo », « Vocal pour tous », « Vocal pour Hugo »…
pub fn scope_name(scope: &Scope, messages: &crate::Messages) -> String {
    let texts: &Texts = &messages.tui;
    let permission = scope
        .permission
        .as_ref()
        .map(|reach| reach_name(reach, messages));
    match (&scope.member, permission) {
        (None, None) => texts.whole_group.to_owned(),
        (Some(member), None) => member.clone(),
        (None, Some(permission)) => fill(texts.for_everyone, &[&permission]),
        (Some(member), Some(permission)) => fill(texts.for_member, &[&permission, member]),
    }
}
