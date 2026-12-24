//! Ce que contient le menu, d'après l'état de Loquet.

use dbus::arg::{PropMap, RefArg, Variant};
use loquet::protocol::{Group, Opening, Scope, Share, Status};

use crate::{describe_opening, describe_time_left, messages::Messages, share, vpn};

/// Une entrée au format de `dbusmenu` : son numéro, ses propriétés et ce qu'elle contient.
pub type Layout = (i32, PropMap, Vec<Variant<Box<dyn RefArg>>>);

#[derive(Clone, PartialEq)]
pub struct Entry {
    pub key: Key,
    label: String,
    pub children: Vec<Entry>,
}

/// Ce que désigne une entrée, quel que soit son texte du moment.
#[derive(Clone, PartialEq)]
pub enum Key {
    Root,
    Title,
    Permanent,
    Separator(u8),
    OpenMenu,
    CutMenu,
    TunnelMenu,
    Action(Action),
}

#[derive(Clone, PartialEq)]
pub enum Action {
    Open {
        group: String,
    },
    Close {
        group: String,
        scope: Scope,
    },
    StopShare {
        number: u64,
    },
    Cut,
    Lift,
    /// Y faire passer tout Internet, ou arrêter.
    Tunnel {
        link: Option<String>,
    },
    Interface,
    Retry,
}

impl Entry {
    pub fn menu(status: &Result<Status, String>, messages: &Messages) -> Self {
        let texts = &messages.tray;
        let mut entries = vec![Self::new(Key::Title, title(status, messages))];
        match status {
            Err(_) => {
                entries.push(Self::new(Key::Separator(0), ""));
                entries.push(Self::action(Action::Retry, texts.retry));
            }
            Ok(status) => {
                let permanent = permanent(status, messages);
                entries.extend(permanent.map(|text| Self::new(Key::Permanent, text)));
                entries.push(Self::new(Key::Separator(0), ""));
                // Pendant une coupure aussi : leur serveur tourne encore.
                entries.extend(status.shares.iter().map(|share| {
                    let details = share_details(share, messages);
                    let label = texts.stop_share.replace("{details}", &details);
                    let number = share.number;
                    let label = label.replacen("{}", share::name(share), 1);
                    Self::action(Action::StopShare { number }, label)
                }));
                if status.lockdown {
                    entries.push(Self::action(Action::Lift, texts.lift));
                } else {
                    entries.extend(openings(status).map(|(group, opening)| {
                        let details = describe_opening(opening, messages);
                        let label = texts.close.replace("{details}", &details);
                        let action = Action::Close {
                            group: group.name.clone(),
                            scope: opening.scope.clone(),
                        };
                        Self::action(action, label.replacen("{group}", &group.name, 1))
                    }));
                    let groups: Vec<Self> = openable(status)
                        .map(|group| Self::open(group, messages))
                        .collect();
                    if !groups.is_empty() {
                        entries.push(Self::submenu(Key::OpenMenu, texts.open, groups));
                    }
                    entries.push(Self::new(Key::Separator(1), ""));
                    // Dans un sous-menu : un clic à côté ne doit pas tout couper.
                    let confirm = Self::action(Action::Cut, texts.confirm_cut);
                    entries.push(Self::submenu(Key::CutMenu, texts.cut, vec![confirm]));
                }
                entries.push(Self::new(Key::Separator(2), ""));
                entries.extend(Self::tunnel(status, messages));
                entries.push(Self::action(Action::Interface, texts.interface));
            }
        }
        Self::submenu(Key::Root, "", entries)
    }

    fn new(key: Key, label: impl Into<String>) -> Self {
        Self::submenu(key, label, Vec::new())
    }

    fn action(action: Action, label: impl Into<String>) -> Self {
        Self::new(Key::Action(action), label)
    }

    fn submenu(key: Key, label: impl Into<String>, children: Vec<Self>) -> Self {
        Self {
            key,
            label: label.into(),
            children,
        }
    }

    fn open(group: &Group, messages: &Messages) -> Self {
        let mut label = group.name.clone();
        if !group.sensitive.is_empty() {
            let sensitive = messages.tray.sensitive;
            label += &sensitive.replace("{}", &group.sensitive.join(", "));
        }
        let group = group.name.clone();
        Self::action(Action::Open { group }, label)
    }

    /// Rien si aucun lien ne peut servir de tunnel complet.
    fn tunnel(status: &Status, messages: &Messages) -> Option<Self> {
        let texts = &messages.tray;
        let current = status.full_tunnel.as_ref().map(|tunnel| &tunnel.link);
        let others = status.full_tunnel_links.iter();
        let mut choices: Vec<Self> = others
            .filter(|link| Some(*link) != current)
            .map(|link| {
                let label = texts.tunnel_on.replace("{}", link);
                let link = Some(link.clone());
                Self::action(Action::Tunnel { link }, label)
            })
            .collect();
        if current.is_some() {
            let stop = Self::action(Action::Tunnel { link: None }, texts.stop_tunnel);
            choices.insert(0, stop);
        }
        let label = tunnel(status, messages).unwrap_or_else(|| texts.no_tunnel.to_owned());
        (!choices.is_empty()).then(|| Self::submenu(Key::TunnelMenu, label, choices))
    }

    /// L'entrée de cette clé, celle-ci comprise.
    pub fn find(&self, key: &Key) -> Option<&Self> {
        if self.key == *key {
            return Some(self);
        }
        self.children.iter().find_map(|child| child.find(key))
    }

    pub fn properties(&self) -> PropMap {
        let mut properties = PropMap::new();
        let mut set = |name: &str, value: Box<dyn RefArg>| {
            properties.insert(name.into(), Variant(value));
        };
        if let Key::Separator(_) = self.key {
            set("type", Box::new("separator".to_owned()));
            return properties;
        }
        // Un « _ » seul soulignerait la lettre qui le suit.
        set("label", Box::new(self.label.replace('_', "__")));
        if let Key::Title | Key::Permanent = self.key {
            set("enabled", Box::new(false));
        }
        if !self.children.is_empty() {
            set("children-display", Box::new("submenu".to_owned()));
        }
        properties
    }
}

pub fn title(status: &Result<Status, String>, messages: &Messages) -> String {
    let texts = &messages.tray;
    let Ok(status) = status else {
        return texts.unreachable.to_owned();
    };
    if status.lockdown {
        return texts.lockdown.to_owned();
    }
    match count(status) {
        0 => texts.none_open.to_owned(),
        1 => texts.one_open.to_owned(),
        count => texts.many_open.replace("{}", &count.to_string()),
    }
}

/// Les accès ouverts : les ouvertures et les partages.
pub fn count(status: &Status) -> usize {
    openings(status).count() + status.shares.len()
}

/// `bob, encore 2 h`
pub fn share_details(share: &Share, messages: &Messages) -> String {
    let with = share::with(&share.with, messages);
    let left = match share.active {
        true => describe_time_left(share.seconds_left, messages),
        false => messages.tui.cut.to_owned(),
    };
    format!("{with}, {left}")
}

pub fn openings(status: &Status) -> impl Iterator<Item = (&Group, &Opening)> {
    let groups = status.groups.iter();
    groups.flat_map(|group| group.openings.iter().map(move |opening| (group, opening)))
}

/// Les groupes permanents actifs. L'icône ne les compte pas comme des ouvertures : elle
/// resterait la même toute l'année.
pub fn permanent(status: &Status, messages: &Messages) -> Option<String> {
    let groups = status.groups.iter().filter(|group| is_always_open(group));
    let names: Vec<&str> = groups.map(|group| group.name.as_str()).collect();
    let text = messages.tray.permanent;
    (!names.is_empty()).then(|| text.replace("{}", &names.join(", ")))
}

/// Le tunnel complet en cours. L'icône principale n'en dit rien : il n'ouvre aucun accès.
pub fn tunnel(status: &Status, messages: &Messages) -> Option<String> {
    let tunnel = status.full_tunnel.as_ref()?;
    let state = vpn::short_state(tunnel.state, messages);
    let text = messages.tray.tunnel.replace("{state}", state);
    Some(text.replace("{link}", &tunnel.link))
}

fn is_always_open(group: &Group) -> bool {
    group.permanent && group.active && group.openings.is_empty()
}

/// Les groupes qu'il reste à ouvrir en entier.
fn openable(status: &Status) -> impl Iterator<Item = &Group> {
    status.groups.iter().filter(|group| {
        let mut others = status.groups.iter();
        // Celui de NixOS l'emporte.
        let is_replaced =
            !group.permanent && others.any(|other| other.permanent && other.name == group.name);
        let mut openings = group.openings.iter();
        let is_open = openings.any(|opening| opening.scope == Scope::default());
        !is_replaced && !is_open && !is_always_open(group)
    })
}
