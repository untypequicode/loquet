//! Les fausses données, et ce qu'ouvrir, fermer et couper leur font.

use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Own,
    Permanent,
    Restricted,
}

pub struct Member {
    pub name: &'static str,
    pub devices: &'static str,
}

pub struct Permission {
    pub name: &'static str,
    pub ports: &'static str,
    pub incoming: bool,
    pub sensitive: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub struct Scope {
    pub member: Option<usize>,
    pub permission: Option<usize>,
}

impl Scope {
    pub const ALL: Self = Self {
        member: None,
        permission: None,
    };

    pub fn contains(&self, other: &Self) -> bool {
        (self.member.is_none() || self.member == other.member)
            && (self.permission.is_none() || self.permission == other.permission)
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        fn meet(a: Option<usize>, b: Option<usize>) -> bool {
            a.is_none() || b.is_none() || a == b
        }
        meet(self.member, other.member) && meet(self.permission, other.permission)
    }
}

pub struct Opening {
    pub scope: Scope,
    /// Absent : jusqu'au redémarrage.
    pub until: Option<Instant>,
    pub warned: bool,
}

pub struct Group {
    pub name: &'static str,
    pub kind: Kind,
    pub link: Option<&'static str>,
    pub members: Vec<Member>,
    pub permissions: Vec<Permission>,
    pub openings: Vec<Opening>,
    /// Un groupe permanent fermé à la main.
    pub closed: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub enum State {
    Open,
    Partly,
    Off,
}

impl Group {
    pub fn state(&self) -> State {
        if self.kind == Kind::Own
            || (self.kind == Kind::Permanent && !self.closed)
            || self.whole().is_some()
        {
            State::Open
        } else if self.openings.is_empty() {
            State::Off
        } else {
            State::Partly
        }
    }

    pub fn whole(&self) -> Option<&Opening> {
        self.openings.iter().find(|o| o.scope == Scope::ALL)
    }

    /// Le nom d'une autorisation dans une phrase.
    pub fn permission_name(&self, index: usize) -> String {
        let permission = &self.permissions[index];
        if permission.incoming {
            permission.name.to_owned()
        } else {
            format!("{} en sortie", permission.name)
        }
    }

    pub fn is_sensitive(&self, scope: Scope) -> bool {
        self.permissions
            .iter()
            .enumerate()
            .any(|(i, p)| p.sensitive && scope.permission.is_none_or(|only| only == i))
    }

    /// « Hugo », « Vocal pour tous », « Vocal pour Hugo »…
    pub fn scope_name(&self, scope: Scope) -> String {
        let member = scope.member.map(|m| self.members[m].name);
        match (member, scope.permission) {
            (None, None) => "tout le groupe".to_owned(),
            (Some(member), None) => member.to_owned(),
            (None, Some(p)) => format!("{} pour tous", self.permission_name(p)),
            (Some(member), Some(p)) => format!("{} pour {member}", self.permission_name(p)),
        }
    }

    pub fn open(&mut self, scope: Scope, until: Option<Instant>) {
        self.openings.retain(|o| !scope.contains(&o.scope));
        self.openings.push(Opening {
            scope,
            until,
            warned: false,
        });
    }
}

fn incoming(name: &'static str, ports: &'static str) -> Permission {
    Permission {
        name,
        ports,
        incoming: true,
        sensitive: false,
    }
}

fn sensitive(name: &'static str, ports: &'static str) -> Permission {
    Permission {
        sensitive: true,
        ..incoming(name, ports)
    }
}

fn everything_out() -> Permission {
    Permission {
        incoming: false,
        ..incoming("tout", "")
    }
}

fn members(list: &[(&'static str, &'static str)]) -> Vec<Member> {
    list.iter()
        .map(|&(name, devices)| Member { name, devices })
        .collect()
}

pub fn groups(now: Instant) -> Vec<Group> {
    let opening = |member, permission, seconds| Opening {
        scope: Scope { member, permission },
        until: Some(now + Duration::from_secs(seconds)),
        warned: false,
    };
    let group = |name, members, permissions| Group {
        name,
        kind: Kind::Restricted,
        link: Some("WireGuard « maison »"),
        members,
        permissions,
        openings: Vec::new(),
        closed: false,
    };
    vec![
        Group {
            kind: Kind::Own,
            link: Some("Tailscale"),
            ..group(
                "Mes PC",
                members(&[("bureau", "ce PC"), ("portable", ""), ("salon", "")]),
                vec![incoming("tout", ""), everything_out()],
            )
        },
        Group {
            kind: Kind::Permanent,
            ..group(
                "Amis web",
                members(&[("Léa", "pc-lea"), ("Hugo", "tour-hugo, steam-deck")]),
                vec![
                    incoming("HTTP", "80 TCP"),
                    incoming("HTTPS", "443 TCP"),
                    incoming("Sites en cours", "3000-3772 TCP"),
                    everything_out(),
                ],
            )
        },
        group(
            "Minecraft",
            members(&[
                ("Léa", "pc-lea"),
                ("Hugo", "tour-hugo, steam-deck"),
                ("Inès", "pc-ines"),
                ("Sami", "mac-sami"),
            ]),
            vec![
                incoming("Minecraft", "25565 TCP"),
                incoming("Vocal", "24454 UDP"),
                everything_out(),
            ],
        ),
        Group {
            openings: vec![opening(Some(0), None, 4371), opening(Some(1), Some(1), 312)],
            ..group(
                "Projet photo",
                members(&[
                    ("Inès", "pc-ines"),
                    ("Sami", "mac-sami, ipad"),
                    ("Léa", "pc-lea"),
                ]),
                vec![
                    incoming("Galerie", "8080 TCP"),
                    incoming("Retouche", "9000-9010 TCP"),
                    everything_out(),
                ],
            )
        },
        Group {
            link: Some("Tailscale"),
            ..group(
                "Dépannage",
                members(&[("Sami", "mac-sami")]),
                vec![
                    incoming("Journal", "8090 TCP"),
                    sensitive("SSH", "22 TCP"),
                    sensitive("Bureau distant", "3389 TCP"),
                    everything_out(),
                ],
            )
        },
        Group {
            link: None,
            ..group(
                "Famille",
                members(&[("Nadia", "pc-nadia")]),
                vec![incoming("Films", "8096 TCP"), everything_out()],
            )
        },
    ]
}
