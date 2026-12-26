//! Gérer les groupes, les membres, les services et les liens : les menus, les fenêtres à
//! remplir et les confirmations.

use std::{
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::PathBuf,
};

use loquet::{
    check::Check,
    protocol::{
        CatalogEntry, Change, Export, LinkKind, Origin, Permission, Protocol, Reach, Recipient,
        Refusal, RemovedMember, Request, Response, Scope, Share, TunnelState,
    },
};
use ratatui::crossterm::event::KeyCode;

use super::{App, Modal, Page, Purpose, Row, relays::cancellation};
use crate::{
    check, describe_device_links, describe_ranges, export, import, join, names,
    relay::Awaited,
    share::{
        self,
        path::{Dropped, at_home, choose, dropped},
    },
    tui::{
        board::scope_name,
        form::{Ask, Edit, Field, Form, Kind, Preview, Problem, Wanted, plain_fields},
        text::{fill, foreign},
    },
    vpn,
};

pub struct Menu {
    pub title: String,
    pub notes: Vec<String>,
    pub items: Vec<Item>,
    pub at: usize,
}

pub struct Item {
    pub label: String,
    pub detail: String,
    pub is_sensitive: bool,
    action: Action,
}

pub(super) enum Action {
    Fill(Kind),
    /// Un téléphone, pour ce membre ou pour quelqu'un à écrire.
    Phone(Option<String>),
    /// Choisir ce que vise une nouvelle autorisation, pour ce membre seul ou pour tous.
    Target {
        group: String,
        member: Option<String>,
    },
    Device {
        member: String,
        device: String,
    },
    Do(Change),
    /// Y faire passer tout Internet, ou arrêter.
    Tunnel(Option<String>),
    Confirm(Request),
    /// Prolonger une ouverture qui n'a pas sa ligne, ou la fermer.
    Extend {
        group: String,
        scope: Scope,
        opening: u64,
    },
    Close {
        group: String,
        scope: Scope,
    },
    KeepOriginal(PathBuf),
    DeleteOriginal(PathBuf),
}

pub struct Confirm {
    pub title: String,
    pub lines: Vec<String>,
    pub verb: &'static str,
    /// Ce que fait Échap.
    pub escape: &'static str,
    request: Request,
    purpose: Purpose,
}

impl Item {
    pub(super) fn new(label: impl Into<String>, action: Action) -> Self {
        Self {
            label: label.into(),
            detail: String::new(),
            is_sensitive: false,
            action,
        }
    }

    fn detail(self, detail: String) -> Self {
        Self { detail, ..self }
    }
}

impl App {
    // ---- Les touches

    pub(super) fn add(&mut self) {
        self.notice = None;
        let texts = self.texts();
        let mut items = Vec::new();
        let mut notes = Vec::new();
        match self.page() {
            Page::Group { is_own: true, .. } => {}
            Page::Group {
                permanent: true,
                name,
                ..
            } => notes.push(self.explain(&Refusal::PermanentGroup(name))),
            Page::Group { name: group, .. } => {
                if let Some(member) = self.chosen_member() {
                    let kind = Kind::DeviceAdd {
                        member: member.clone(),
                    };
                    let label = fill(texts.add_device, &[&member]);
                    items.push(Item::new(label, Action::Fill(kind)));
                    if !self.board.shared.is_empty() {
                        let label = fill(texts.attach_to, &[&member]);
                        let kind = self.attachment(Some(member.clone()), "", 0);
                        items.push(Item::new(label, Action::Fill(kind)));
                    }
                    let label = fill(texts.add_permission_for, &[&member]);
                    let action = Action::Target {
                        group: group.clone(),
                        member: Some(member),
                    };
                    items.push(Item::new(label, action));
                }
                let kind = Kind::MemberAdd {
                    group: group.clone(),
                };
                let label = fill(texts.add_member, &[&group]);
                items.push(Item::new(label, Action::Fill(kind)));
                let label = fill(texts.add_permission_for, &[&group]);
                let member = None;
                items.push(Item::new(label, Action::Target { group, member }));
            }
            Page::Shares | Page::Services | Page::Links | Page::Relays => {}
        }
        items.push(Item::new(texts.add_group, Action::Fill(Kind::GroupAdd)));
        items.push(Item::new(texts.add_service, Action::Fill(Kind::ServiceAdd)));
        items.push(Item::new(texts.import_link, Action::Fill(Kind::Import)));
        items.push(Item::new(texts.join_relay, Action::Fill(Kind::RelayJoin)));
        if !self.board.relays.is_empty() {
            let invite = self.guest(false, None);
            items.push(Item::new(texts.invite, Action::Fill(invite)));
        }
        let member = self.chosen_member();
        let phone = match &member {
            Some(member) => fill(texts.add_phone_to, &[member]),
            None => texts.add_phone.to_owned(),
        };
        items.extend(self.phone_item(phone, member));
        // Ce qui correspond à la page est choisi d'avance.
        let at = match self.page() {
            Page::Services => 1,
            Page::Links => 2,
            // Inviter, dès qu'il y a par où.
            Page::Relays => 3 + usize::from(!self.board.relays.is_empty()),
            Page::Group { .. } | Page::Shares => 0,
        };
        self.modals.push(Modal::Menu(Menu {
            title: texts.add_title.to_owned(),
            notes,
            items,
            at,
        }));
    }

    pub(super) fn modify(&mut self) {
        self.notice = None;
        if self.show_member() || self.explain_read_only() {
            return;
        }
        let texts = self.texts();
        let menu = match self.chosen() {
            None => match self.page() {
                Page::Group { name: group, .. } => {
                    let rename = Kind::GroupRename {
                        group: group.clone(),
                    };
                    let link = Kind::GroupLink {
                        group: group.clone(),
                    };
                    let title = group.clone();
                    let export = Kind::Export {
                        group: group.clone(),
                    };
                    let removal = Request::Change(Change::GroupRemove { group });
                    let mut items = vec![
                        Item::new(texts.rename, Action::Fill(rename)),
                        Item::new(texts.choose_link, Action::Fill(link)),
                        Item::new(texts.export, Action::Fill(export)),
                        Item::new(texts.remove_it, Action::Confirm(removal)),
                    ];
                    let mut notes = Vec::new();
                    if self.board.links.is_empty() {
                        items.remove(1);
                        // Tailscale peut suffire.
                        if self
                            .current()
                            .is_some_and(|entry| entry.group.link.is_none())
                        {
                            notes.push(texts.no_link_yet.to_owned());
                        }
                    }
                    Menu {
                        title,
                        notes,
                        items,
                        at: 0,
                    }
                }
                Page::Relays if self.board.relays.is_empty() => {
                    self.info(texts.no_relays_yet);
                    return;
                }
                _ => {
                    self.info(texts.choose_first);
                    return;
                }
            },
            Some(Row::Part(Scope {
                member: Some(member),
                permission: None,
            })) => self.member_menu(member),
            Some(Row::Part(scope)) => {
                let title = scope_name(&scope, self.messages);
                let Some(request) = self.permission_removal(scope) else {
                    return;
                };
                Menu {
                    title,
                    notes: Vec::new(),
                    items: vec![Item::new(texts.remove_it, Action::Confirm(request))],
                    at: 0,
                }
            }
            Some(Row::Share(number)) => {
                let Some(menu) = self.share_menu(number) else {
                    return;
                };
                menu
            }
            Some(Row::Service(name)) => {
                let Some(menu) = self.service_menu(&name) else {
                    return;
                };
                menu
            }
            Some(Row::Shared(id)) => {
                if self.board.own_members().is_empty() {
                    self.info(texts.no_member_to_attach);
                    return;
                }
                let at = self.board.shared.iter().position(|shared| shared.id == id);
                let kind = self.attachment(None, "", at.unwrap_or(0));
                self.act(Action::Fill(kind));
                return;
            }
            Some(Row::Relay(link)) => self.relay_menu(link),
            Some(Row::Guest { member, .. }) => self.guest_menu(member),
            Some(Row::Link(link)) => Menu {
                title: link.clone(),
                notes: Vec::new(),
                items: vec![Item::new(
                    texts.remove_it,
                    Action::Confirm(Request::LinkRemove { link, force: false }),
                )],
                at: 0,
            },
        };
        self.modals.push(Modal::Menu(menu));
    }

    pub(super) fn remove(&mut self) {
        self.notice = None;
        if self.explain_read_only() {
            return;
        }
        let request = match (self.chosen(), self.page()) {
            (None, Page::Group { name: group, .. }) => {
                Request::Change(Change::GroupRemove { group })
            }
            (None, _) => {
                self.info(self.texts().choose_first);
                return;
            }
            (
                Some(Row::Part(Scope {
                    member: Some(member),
                    permission: None,
                })),
                Page::Group { name: group, .. },
            ) => Request::Change(Change::MemberRemove { group, member }),
            (Some(Row::Part(scope)), _) => match self.permission_removal(scope) {
                Some(request) => request,
                None => return,
            },
            (Some(Row::Service(service)), _) => {
                if self.service(&service).map(|entry| entry.origin) == Some(Origin::Builtin) {
                    self.info(self.explain(&Refusal::BuiltinService(service)));
                    return;
                }
                Request::Change(Change::ServiceRemove {
                    service,
                    ports: Vec::new(),
                })
            }
            (Some(Row::Share(number)), _) => Request::ShareStop { number },
            (Some(Row::Link(link) | Row::Relay(link)), _) => {
                Request::LinkRemove { link, force: false }
            }
            (Some(Row::Guest { member, .. }), _) => cancellation(member),
            (Some(Row::Shared(_)), _) => {
                self.info(self.texts().shared_no_access);
                return;
            }
        };
        self.confirm(request);
    }

    /// Par quel lien passe tout Internet, ou aucun.
    pub(super) fn choose_tunnel(&mut self) {
        self.notice = None;
        let (texts, messages) = (self.texts(), self.messages);
        let chosen = match self.chosen() {
            Some(Row::Link(link)) => Some(link),
            _ => None,
        };
        let mut items: Vec<Item> = Vec::new();
        for link in self.board.tunnels() {
            let state = link.full_tunnel.as_ref().map(|tunnel| tunnel.state);
            let state = vpn::state(state.unwrap_or(TunnelState::Off), messages);
            let action = Action::Tunnel(Some(link.name.clone()));
            items.push(Item::new(link.name.clone(), action).detail(state.to_owned()));
        }
        if items.is_empty() {
            self.info(messages.no_tunnel_links);
            return;
        }
        let at = items
            .iter()
            .position(|item| Some(&item.label) == chosen.as_ref());
        let mut at = at.unwrap_or(0);
        let mut notes = vec![texts.tunnel_note.to_owned()];
        if let Some(tunnel) = &self.board.tunnel {
            notes = vpn::details(tunnel, messages);
            items.insert(0, Item::new(texts.stop_tunnel, Action::Tunnel(None)));
            at += usize::from(chosen.is_some());
        }
        self.modals.push(Modal::Menu(Menu {
            title: messages.full_tunnel.to_owned(),
            notes,
            items,
            at,
        }));
    }

    pub(super) fn test(&mut self) {
        self.notice = None;
        let members = self.board.members();
        if members.is_empty() {
            self.info(self.texts().no_member_to_test);
            return;
        }
        let chosen = self.chosen_member();
        let at = members
            .iter()
            .position(|name| Some(name) == chosen.as_ref());
        let texts = self.texts();
        let fields = vec![
            Field::choice(texts.member, members, at.unwrap_or(0)),
            Field::choice(texts.protocol, vec!["TCP".to_owned(), "UDP".to_owned()], 0),
            Field::text(texts.port, texts.port_hint, ""),
        ];
        let mut form = Form::new(Kind::Check, texts.test_title.to_owned(), fields);
        form.at = if at.is_some() { 2 } else { 0 };
        self.modals.push(Modal::Form(form));
    }

    /// Un fichier glissé dans le terminal y arrive aussi comme un texte collé.
    pub fn paste(&mut self, text: &str) {
        let exists = |path: &str| fs::exists(at_home(path)).unwrap_or(false);
        let takes_path = match self.modals.last() {
            None => true,
            Some(Modal::Form(form)) => {
                let kind = &form.kind;
                let takes = matches!(
                    kind,
                    Kind::Share { .. } | Kind::Import | Kind::PhoneFile { .. }
                );
                takes && form.at == 0
            }
            Some(_) => false,
        };
        if takes_path {
            match (dropped(text, exists), self.modals.pop()) {
                (Dropped::Path(path), None) => return self.share(&path),
                (Dropped::Path(path), Some(Modal::Form(mut form))) => {
                    form.rewrite(0, &path);
                    form.error = None;
                    self.suggest(&mut form);
                    self.modals.push(Modal::Form(form));
                    return;
                }
                (Dropped::Several(count), modal) => {
                    let explanation = fill(self.texts().one_at_a_time, &[&count.to_string()]);
                    if let Some(Modal::Form(mut form)) = modal {
                        form.error = Some(explanation);
                        self.modals.push(Modal::Form(form));
                    } else {
                        self.error(explanation);
                    }
                    return;
                }
                (Dropped::Other, None) => {
                    if !text.trim().is_empty() {
                        self.info(self.texts().not_a_path);
                    }
                    return;
                }
                // Un bout de chemin, à écrire là où est le curseur.
                (Dropped::Other, modal) => self.modals.extend(modal),
                (Dropped::Path(_), modal) => self.modals.extend(modal),
            }
        }
        // Un retour à la ligne collé ne doit pas valider, ni une séquence agir.
        let is_invisible = |c: char| if c.is_control() { ' ' } else { c };
        let text: String = text.trim().chars().map(is_invisible).collect();
        if matches!(self.modals.last(), Some(Modal::Form(_))) {
            self.write(&text);
        }
    }

    // ---- Ce qui est choisi

    pub(super) fn chosen(&self) -> Option<Row> {
        self.in_detail.then(|| self.row_at(self.row)).flatten()
    }

    /// Le membre choisi, ou celui de l'autorisation choisie.
    fn chosen_member(&self) -> Option<String> {
        match self.page() {
            Page::Group { is_own: false, .. } if self.in_detail => self.target().member,
            _ => None,
        }
    }

    fn service(&self, name: &str) -> Option<&CatalogEntry> {
        let mut services = self.board.services.iter();
        services.find(|entry| entry.service.name == name)
    }

    /// Dit où changer ce que l'interface ne peut pas changer. Faux si elle le peut.
    fn explain_read_only(&mut self) -> bool {
        let refusal = match (self.page(), self.chosen()) {
            (Page::Group { is_own: true, .. }, _) => {
                self.info(self.texts().own_read_only);
                return true;
            }
            (
                Page::Group {
                    permanent: true,
                    name,
                    ..
                },
                _,
            ) => Refusal::PermanentGroup(name),
            (_, Some(Row::Service(name)))
                if self.service(&name).map(|entry| entry.origin) == Some(Origin::Nixos) =>
            {
                Refusal::PermanentService(name)
            }
            (_, Some(Row::Link(name)))
                if (self.board.links.iter()).any(|link| link.in_nixos && link.name == name) =>
            {
                Refusal::PermanentLink(name)
            }
            _ => return false,
        };
        self.info(self.explain(&refusal));
        true
    }

    /// Les appareils et les noms d'un membre que l'interface ne peut pas changer, et ce qui lui
    /// est ouvert. Faux si ce n'en est pas un.
    fn show_member(&mut self) -> bool {
        let (
            Page::Group {
                is_own, permanent, ..
            },
            Some(Row::Part(Scope {
                member: Some(member),
                permission: None,
            })),
        ) = (self.page(), self.chosen())
        else {
            return false;
        };
        if !is_own && !permanent {
            return false;
        }
        let texts = self.texts();
        let entry = self.current().into_iter();
        let known = entry
            .flat_map(|entry| &entry.group.members)
            .find(|known| known.name == member);
        let devices = known.into_iter().flat_map(|known| &known.devices);
        let mut lines: Vec<String> = devices
            .map(|device| {
                let name = fill(texts.device_item, &[&device.name]);
                let links = describe_device_links(device, self.messages);
                format!("{name} : {links}")
            })
            .collect();
        lines.extend(self.names_of(&member, is_own));
        lines.push(match self.page() {
            Page::Group {
                name,
                permanent: true,
                ..
            } => self.explain(&Refusal::PermanentGroup(name)),
            _ => texts.own_read_only.to_owned(),
        });
        let items = self.opening_items(&member);
        self.modals.push(if items.is_empty() {
            Modal::Message {
                title: member,
                lines,
            }
        } else {
            Modal::Menu(Menu {
                title: member,
                notes: lines,
                items,
                at: 0,
            })
        });
        true
    }

    /// Les noms simples de ce membre, avec leur titre s'il y en a.
    fn names_of(&self, member: &str, is_own: bool) -> Vec<String> {
        let names = self.board.names.iter();
        let mut names = names
            .filter(|name| name.own_device == is_own && name.member == member)
            .map(|name| names::describe_name(name, self.messages))
            .peekable();
        let title = names.peek().map(|_| self.texts().names_note.to_owned());
        title.into_iter().chain(names).collect()
    }

    /// Une autorisation de tous, ouverte pour ce seul membre, n'a pas de ligne à elle : elle se
    /// prolonge et se ferme d'ici.
    fn opening_items(&self, member: &str) -> Vec<Item> {
        let texts = self.texts();
        let Some(entry) = self.current() else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for opening in &entry.group.openings {
            let scope = &opening.scope;
            if scope.member.as_deref() != Some(member) || scope.permission.is_none() {
                continue;
            }
            let name = scope_name(scope, self.messages);
            let group = entry.group.name.clone();
            if opening.seconds_left.is_some() {
                let action = Action::Extend {
                    group: group.clone(),
                    scope: scope.clone(),
                    opening: opening.id,
                };
                items.push(Item::new(fill(texts.extend_part, &[&name]), action));
            }
            let scope = scope.clone();
            let action = Action::Close { group, scope };
            items.push(Item::new(fill(texts.close_part, &[&name]), action));
        }
        items
    }

    fn permission_removal(&self, scope: Scope) -> Option<Request> {
        let (Page::Group { name: group, .. }, Some(Reach { direction, target })) =
            (self.page(), scope.permission)
        else {
            return None;
        };
        Some(Request::Change(Change::PermissionRemove(Permission {
            group,
            member: scope.member,
            direction,
            target,
            except: Vec::new(),
        })))
    }

    // ---- Les partages

    /// Demande avec qui, et pour combien de temps.
    pub(super) fn share(&mut self, path: &str) {
        self.notice = None;
        let texts = self.texts();
        let with = self.board.recipients();
        if with.is_empty() {
            self.info(texts.nobody_to_share_with);
            return;
        }
        // Celui sur qui on est déjà est choisi d'avance.
        let here = match self.page() {
            Page::Group { is_own: true, .. } => Some(Recipient::OwnDevices),
            Page::Group { name, .. } => Some(match self.chosen_member() {
                Some(member) => Recipient::Member(member),
                None => Recipient::Group(name),
            }),
            _ => None,
        };
        let at = with.iter().position(|with| Some(with) == here.as_ref());
        let names = with.iter().map(|with| share::with(with, self.messages));
        let fields = vec![
            Field::text(texts.path, texts.path_hint, path),
            Field::choice(texts.with, names.collect(), at.unwrap_or(0)),
            Field::text(texts.time, texts.time_hint, "2h"),
        ];
        let mut form = Form::new(Kind::Share { with }, texts.share_title.to_owned(), fields);
        form.notes.push(texts.share_note.to_owned());
        form.at = usize::from(!path.is_empty());
        self.modals.push(Modal::Form(form));
    }

    fn chosen_share(&mut self) -> Option<Share> {
        let Some(Row::Share(number)) = self.chosen() else {
            let texts = self.texts();
            self.info(match self.board.shares.is_empty() {
                true => texts.no_shares_yet,
                false => texts.choose_first,
            });
            return None;
        };
        let mut shares = self.board.shares.iter();
        shares.find(|share| share.number == number).cloned()
    }

    pub(super) fn extend_share(&mut self) {
        if let Some(share) = self.chosen_share() {
            self.act(Action::Fill(extension(&share)));
        }
    }

    pub(super) fn stop_share(&mut self) {
        if let Some(share) = self.chosen_share() {
            let request = Request::ShareStop {
                number: share.number,
            };
            self.start(request, self.stopping(&share));
        }
    }

    fn stopping(&self, share: &Share) -> Purpose {
        Purpose::Share {
            form: None,
            done: fill(self.texts().share_stopped, &[share::name(share)]),
        }
    }

    /// Les adresses à donner, puis quoi en faire.
    fn share_menu(&self, number: u64) -> Option<Menu> {
        let texts = self.texts();
        let mut shares = self.board.shares.iter();
        let share = shares.find(|share| share.number == number)?;
        let mut notes = vec![share.path.clone()];
        notes.extend(share::addresses(share, self.messages));
        Some(Menu {
            title: format!(
                "{} · {}",
                share::name(share),
                share::with(&share.with, self.messages)
            ),
            notes,
            items: vec![
                Item::new(texts.extend_share, Action::Fill(extension(share))),
                Item::new(
                    texts.stop_share,
                    Action::Confirm(Request::ShareStop { number }),
                ),
            ],
            at: 0,
        })
    }

    /// Les adresses restent à l'écran : il faut encore les envoyer.
    pub(super) fn show_share(&mut self, share: &Share) {
        self.notice = None;
        self.created = Some((Page::Shares, Some(Row::Share(share.number))));
        let mut lines = vec![share::shared(share, self.messages)];
        lines.extend(share::addresses(share, self.messages));
        lines.extend(share::warning(share, self.messages).map(str::to_owned));
        lines.push(String::new());
        lines.push(fill(self.texts().share_details, &[&share.path]));
        self.show(Modal::Message {
            title: self.texts().shared_title.to_owned(),
            lines,
        });
    }

    // ---- Les menus

    fn member_menu(&self, member: String) -> Menu {
        let texts = self.texts();
        let kind = Kind::DeviceAdd {
            member: member.clone(),
        };
        let mut items = self.opening_items(&member);
        let entry = self.current();
        let mut members = entry.into_iter().flat_map(|entry| &entry.group.members);
        if let Some(known) = members.find(|known| known.name == member) {
            items.extend(known.devices.iter().map(|device| {
                let action = Action::Device {
                    member: member.clone(),
                    device: device.name.clone(),
                };
                let label = fill(texts.device_item, &[&device.name]);
                Item::new(label, action).detail(describe_device_links(device, self.messages))
            }));
        }
        items.push(Item::new(texts.new_device, Action::Fill(kind)));
        items.extend(self.phone_item(texts.add_phone, Some(member.clone())));
        if self.relay_here().is_some() {
            let invite = self.guest(false, Some(member.clone()));
            items.push(Item::new(texts.invite_member, Action::Fill(invite)));
        }
        if !self.board.shared.is_empty() {
            let kind = self.attachment(Some(member.clone()), "", 0);
            items.push(Item::new(texts.attach, Action::Fill(kind)));
        }
        if let Page::Group { name: group, .. } = self.page() {
            let label = fill(texts.remove_from_group, &[&group]);
            let change = Change::MemberRemove {
                group,
                member: member.clone(),
            };
            items.push(Item::new(label, Action::Confirm(Request::Change(change))));
        }
        Menu {
            notes: self.names_of(&member, false),
            title: member,
            items,
            at: 0,
        }
    }

    fn device_menu(&self, member: String, device: String) -> Menu {
        let texts = self.texts();
        let (new_address, rename) = (
            Kind::AddressAdd {
                member: member.clone(),
                device: device.clone(),
            },
            Kind::DeviceRename {
                member: member.clone(),
                device: device.clone(),
            },
        );
        let primary = Change::MemberPrimary {
            member: member.clone(),
            device: device.clone(),
        };
        let mut items = vec![
            Item::new(texts.add_address, Action::Fill(new_address)),
            Item::new(texts.rename, Action::Fill(rename)),
            Item::new(fill(texts.make_primary, &[&member]), Action::Do(primary)),
        ];
        let removal = |addresses| {
            Action::Confirm(Request::Change(Change::DeviceRemove {
                member: member.clone(),
                device: device.clone(),
                addresses,
            }))
        };
        let entry = self.current();
        let members = entry.into_iter().flat_map(|entry| &entry.group.members);
        let mut devices = members
            .filter(|known| known.name == member)
            .flat_map(|known| &known.devices);
        let mut notes = Vec::new();
        if let Some(known) = devices.find(|known| known.name == device) {
            notes.push(describe_device_links(known, self.messages));
            let has_tailscale = known.tailscale.is_some();
            if !has_tailscale && !self.board.shared.is_empty() {
                let kind = self.attachment(Some(member.clone()), &device, 0);
                items.push(Item::new(texts.attach, Action::Fill(kind)));
            }
            if has_tailscale && !known.addresses.is_empty() {
                let link = match known.preferred.unwrap_or_default() {
                    LinkKind::Wireguard => LinkKind::Tailscale,
                    LinkKind::Tailscale => LinkKind::Wireguard,
                };
                let change = Change::DevicePrefer {
                    member: member.clone(),
                    device: device.clone(),
                    link,
                };
                let label = fill(texts.prefer, &[&link.to_string()]);
                items.push(Item::new(label, Action::Do(change)));
            }
            // Retirer le seul lien retirerait l'appareil : c'est le dernier choix.
            if known.addresses.len() > 1 || has_tailscale {
                items.extend(known.addresses.iter().map(|address| {
                    let label = fill(texts.remove_one, &[&address.to_string()]);
                    Item::new(label, removal(vec![*address]))
                }));
            }
            if has_tailscale {
                let detach = Change::DeviceDetach {
                    member: member.clone(),
                    device: device.clone(),
                };
                let action = Action::Confirm(Request::Change(detach));
                items.push(Item::new(texts.detach, action));
            }
        }
        items.push(Item::new(texts.remove_device, removal(Vec::new())));
        Menu {
            title: format!("{member} · {device}"),
            notes,
            items,
            at: 0,
        }
    }

    fn service_menu(&self, name: &str) -> Option<Menu> {
        let texts = self.texts();
        let CatalogEntry { service, origin } = self.service(name)?;
        let mark = Change::ServiceMark {
            service: name.to_owned(),
            sensitive: !service.sensitive,
        };
        let label = if service.sensitive {
            texts.unmark
        } else {
            texts.mark
        };
        let mut items = vec![Item::new(label, Action::Do(mark))];
        let mut notes = describe_ranges(&service.tcp, &service.udp);
        if *origin == Origin::Builtin {
            notes.push(self.explain(&Refusal::BuiltinService(name.to_owned())));
        } else {
            let removal = |ports| {
                Action::Confirm(Request::Change(Change::ServiceRemove {
                    service: name.to_owned(),
                    ports,
                }))
            };
            let kind = Kind::PortsAdd {
                service: name.to_owned(),
            };
            items.push(Item::new(texts.add_ports, Action::Fill(kind)));
            let tcp = service.tcp.iter().map(|range| (Protocol::Tcp, range));
            let udp = service.udp.iter().map(|range| (Protocol::Udp, range));
            if service.tcp.len() + service.udp.len() > 1 {
                items.extend(tcp.chain(udp).map(|(protocol, range)| {
                    let label = fill(texts.remove_one, &[&format!("{protocol} {range}")]);
                    Item::new(label, removal(vec![(protocol, range.clone())]))
                }));
            }
            items.push(Item::new(texts.remove_service, removal(Vec::new())));
        }
        Some(Menu {
            title: name.to_owned(),
            notes,
            items,
            at: 0,
        })
    }

    /// Le catalogue, et de quoi écrire un port.
    fn target_menu(&self, group: String, member: Option<String>) -> Menu {
        let texts = self.texts();
        let wanted = |target| {
            Action::Fill(Kind::Permission {
                group: group.clone(),
                member: member.clone(),
                target,
            })
        };
        let mut items = vec![
            Item::new(texts.tcp_port, wanted(Wanted::Ports(Protocol::Tcp))),
            Item::new(texts.udp_port, wanted(Wanted::Ports(Protocol::Udp))),
        ];
        if member.is_none() {
            let action = wanted(Wanted::Everything);
            items.push(Item::new(texts.everything_out, action));
        }
        items.extend(
            self.board
                .services
                .iter()
                .map(|CatalogEntry { service, .. }| Item {
                    is_sensitive: service.sensitive,
                    ..Item::new(
                        service.name.clone(),
                        wanted(Wanted::Service(service.name.clone())),
                    )
                    .detail(describe_ranges(&service.tcp, &service.udp).join(", "))
                }),
        );
        Menu {
            title: fill(texts.permission_title, &[member.as_ref().unwrap_or(&group)]),
            notes: Vec::new(),
            items,
            at: 0,
        }
    }

    pub(super) fn menu_key(&mut self, code: KeyCode, mut menu: Menu) {
        let last = menu.items.len() - 1;
        match code {
            KeyCode::Up | KeyCode::Char('k') => menu.at = menu.at.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => menu.at = (menu.at + 1).min(last),
            KeyCode::Home => menu.at = 0,
            KeyCode::End => menu.at = last,
            KeyCode::Enter => {
                self.act(menu.items.swap_remove(menu.at).action);
                return;
            }
            _ => {}
        }
        self.modals.push(Modal::Menu(menu));
    }

    pub(super) fn act(&mut self, action: Action) {
        match action {
            Action::Phone(member) => self.ask_phone(member),
            Action::Fill(kind) => {
                let mut form = self.form(kind);
                self.suggest(&mut form);
                self.ask_preview(&mut form);
                self.modals.push(Modal::Form(form));
            }
            Action::Target { group, member } => {
                let menu = self.target_menu(group, member);
                self.modals.push(Modal::Menu(menu));
            }
            Action::Device { member, device } => {
                let menu = self.device_menu(member, device);
                self.modals.push(Modal::Menu(menu));
            }
            Action::Do(change) => {
                if !self.is_asking_already() {
                    let purpose = self.change_purpose(&change, None);
                    self.start(Request::Change(change), purpose);
                }
            }
            Action::Tunnel(None) => {
                self.info(self.texts().tunnel_stopping);
                self.start(Request::VpnOff, Purpose::Tunnel(false));
            }
            Action::Tunnel(Some(link)) => {
                if !self.is_asking_already() {
                    self.info(fill(self.texts().tunnel_starting, &[&link]));
                    self.start(Request::VpnOn { link }, Purpose::Tunnel(true));
                }
            }
            Action::Confirm(request) => self.confirm(request),
            Action::Extend {
                group,
                scope,
                opening,
            } => self.ask_time(group, scope, Some(opening)),
            Action::Close { group, scope } => self.close_part(group, scope, false),
            Action::KeepOriginal(path) => {
                self.info(import::original_left(&path, self.messages));
            }
            Action::DeleteOriginal(path) => match import::delete_original(&path, self.messages) {
                Ok(done) => self.info(done),
                Err(explanation) => self.error(explanation),
            },
        }
    }

    // ---- Les fenêtres à remplir

    fn attachment(&self, member: Option<String>, device: &str, at: usize) -> Kind {
        Kind::DeviceAttach {
            shared: self.board.shared.clone(),
            at,
            member,
            device: device.to_owned(),
        }
    }

    fn form(&self, kind: Kind) -> Form {
        let texts = self.texts();
        let title = match &kind {
            Kind::GroupAdd => texts.add_group.to_owned(),
            Kind::GroupRename { group: name } | Kind::DeviceRename { device: name, .. } => {
                fill(texts.rename_title, &[name])
            }
            Kind::GroupLink { group } => fill(texts.link_title, &[group]),
            Kind::MemberAdd { group } => fill(texts.add_member, &[group]),
            Kind::DeviceAdd { member } => fill(texts.add_device, &[member]),
            Kind::DeviceAttach { .. } => texts.attach.to_owned(),
            Kind::AddressAdd { device, .. } => fill(texts.address_title, &[device]),
            Kind::Permission { group, target, .. } => {
                let target = match target {
                    Wanted::Ports(protocol) => protocol.to_string(),
                    Wanted::Service(name) => name.clone(),
                    Wanted::Everything => self.messages.everything.to_owned(),
                };
                let title = fill(texts.permission_title, &[group]);
                format!("{title} · {target}")
            }
            Kind::ServiceAdd => texts.add_service.to_owned(),
            Kind::PortsAdd { service } => fill(texts.ports_title, &[service]),
            Kind::Import => texts.import_link.to_owned(),
            Kind::Check => texts.test_title.to_owned(),
            Kind::Export { group } => fill(texts.export_title, &[group]),
            Kind::RelayJoin => texts.join_title.to_owned(),
            Kind::PhoneFile { .. } | Kind::RelayGuest { is_phone: true, .. } => {
                texts.phone_title.to_owned()
            }
            Kind::RelayGuest { .. } => texts.invite_title.to_owned(),
            Kind::Share { .. } => texts.share_title.to_owned(),
            Kind::ShareExtend { name, .. } => fill(texts.extend_title, &[name]),
        };
        let mut fields = plain_fields(&kind, texts);
        let mut notes = Vec::new();
        match &kind {
            Kind::GroupAdd => notes.push(texts.new_group_note.to_owned()),
            Kind::GroupLink { group } => {
                let links = self.board.links.iter().map(|link| link.name.clone());
                let links: Vec<String> = links.collect();
                let current = self.entry_named(group);
                let current = current.and_then(|entry| entry.group.link.as_ref());
                let at = links.iter().position(|link| Some(link) == current);
                fields = vec![Field::choice(texts.link, links, at.unwrap_or(0))];
            }
            Kind::MemberAdd { group } => {
                let entry = self.entry_named(group);
                let mut known = self.board.members();
                known.retain(|name| {
                    let mut members = entry.iter().flat_map(|entry| &entry.group.members);
                    !members.any(|member| member.name == *name)
                });
                if !known.is_empty() {
                    notes.push(fill(texts.known_members, &[&known.join(", ")]));
                }
            }
            Kind::Permission {
                group,
                member,
                target,
            } => {
                if !matches!(target, Wanted::Everything) {
                    let entry = self.entry_named(group);
                    let members = entry.into_iter().flat_map(|entry| &entry.group.members);
                    let mut who = vec![texts.all_members.to_owned()];
                    who.extend(members.map(|member| member.name.clone()));
                    let at = member.as_ref().and_then(|member| {
                        // Un membre peut s'appeler « tous les membres ».
                        who.iter().skip(1).position(|name| name == member)
                    });
                    let ways = vec![texts.way_in.to_owned(), texts.way_out.to_owned()];
                    fields = vec![
                        Field::choice(texts.who, who, at.map_or(0, |at| at + 1)),
                        Field::choice(texts.way, ways, 0),
                    ];
                }
                if let Wanted::Ports(_) = target {
                    fields.push(Field::text(texts.port, texts.range_hint, ""));
                    fields.push(Field::text(texts.except, texts.except_hint, "").optional());
                }
            }
            Kind::DeviceAttach {
                shared,
                at,
                member,
                device,
            } => {
                let members = self.board.own_members();
                let known = members
                    .iter()
                    .position(|name| Some(name) == member.as_ref());
                let names = shared.iter().map(|shared| foreign(&shared.name));
                fields = vec![
                    Field::choice(texts.member, members, known.unwrap_or(0)),
                    Field::choice(texts.shared_device, names.collect(), *at),
                    Field::text(texts.device, texts.device_hint, device),
                ];
                notes.push(texts.attach_note.to_owned());
            }
            Kind::Import => notes.push(texts.import_note.to_owned()),
            Kind::RelayJoin => notes.push(texts.join_note.to_owned()),
            Kind::RelayGuest { is_phone, .. } => notes = self.guest_notes(*is_phone),
            Kind::Export { group } => {
                fields = vec![Field::text(texts.file, "", &export_file(group))];
                notes.push(texts.export_note.to_owned());
            }
            _ => {}
        }
        let first = match &kind {
            Kind::DeviceAttach { member: None, .. } => 0,
            Kind::DeviceAttach { shared, .. } if shared.len() > 1 => 1,
            Kind::DeviceAttach { .. } => 2,
            Kind::Permission {
                target: Wanted::Ports(_),
                ..
            } => 2,
            _ => 0,
        };
        let mut form = Form::new(kind, title, fields);
        form.notes = notes;
        form.at = first;
        form
    }

    /// Vrai si une lettre tapée s'écrit quelque part, même sous la question de la coupure.
    pub fn takes_text(&self) -> bool {
        let mut modals = self.modals.iter().rev();
        match modals.find(|modal| !matches!(modal, Modal::Cut)) {
            Some(Modal::Form(form)) => form.takes_text(),
            _ => false,
        }
    }

    /// Écrit dans la fenêtre du dessus.
    pub(super) fn write(&mut self, text: &str) {
        if let Some(Modal::Form(mut form)) = self.modals.pop() {
            self.edit(&mut form, Edit::Insert(text));
            self.modals.push(Modal::Form(form));
        }
    }

    fn edit(&mut self, form: &mut Form, edit: Edit) {
        if form.edit(edit) {
            form.error = None;
            form.submits = false;
            self.suggest(form);
            self.ask_preview(form);
        }
    }

    pub(super) fn manage_key(&mut self, code: KeyCode, mut form: Form) {
        let last = form.fields.len().saturating_sub(1);
        let mut buffer = [0; 4];
        let edit = match code {
            KeyCode::Enter => return self.validate(form),
            KeyCode::Up | KeyCode::BackTab => {
                form.at = form.at.saturating_sub(1);
                None
            }
            KeyCode::Down | KeyCode::Tab => {
                form.at = (form.at + 1).min(last);
                None
            }
            KeyCode::Left => Some(Edit::Left),
            KeyCode::Right => Some(Edit::Right),
            KeyCode::Home => Some(Edit::Home),
            KeyCode::End => Some(Edit::End),
            KeyCode::Backspace => Some(Edit::Backspace),
            KeyCode::Delete => Some(Edit::Delete),
            KeyCode::Char(c) => Some(Edit::Insert(c.encode_utf8(&mut buffer))),
            _ => None,
        };
        if let Some(edit) = edit {
            self.edit(&mut form, edit);
        }
        self.modals.push(Modal::Form(form));
    }

    fn validate(&mut self, mut form: Form) {
        form.error = None;
        match form.ask() {
            Err(Problem::Empty(label)) => {
                form.error = Some(fill(self.texts().empty_field, &[label]));
            }
            Err(Problem::Usage(error)) => form.error = self.messages.usage_error(&error),
            Ok(Ask::Check(question)) => {
                self.start(Request::Check(question), Purpose::Check);
                return;
            }
            Ok(Ask::Share {
                path,
                with,
                seconds,
            }) => match choose(&path, self.messages) {
                Ok(chosen) => {
                    self.info(self.texts().share_starting);
                    let request = Request::Share {
                        with,
                        path: chosen.path,
                        is_folder: false,
                        port: 0,
                        addresses: Vec::new(),
                        seconds,
                    };
                    let purpose = Purpose::Share {
                        form: Some(Box::new(form)),
                        done: String::new(),
                    };
                    self.start(request, purpose);
                    return;
                }
                Err(explanation) => form.error = Some(explanation),
            },
            Ok(Ask::ShareExtend {
                number,
                opening,
                seconds,
            }) => {
                let request = Request::ShareExtend {
                    number,
                    seconds,
                    opening: Some(opening),
                };
                let done = self.texts().share_extended.to_owned();
                let form = Some(Box::new(form));
                self.start(request, Purpose::Share { form, done });
                return;
            }
            Ok(Ask::Import { file, name }) => {
                let file = at_home(&file);
                // Ouvrir un tube gèlerait l'interface jusqu'à ce que quelqu'un y écrive.
                if fs::metadata(&file).is_ok_and(|metadata| !metadata.is_file()) {
                    form.error = Some(fill(self.texts().not_a_file, &[&file]));
                } else {
                    match import::read(&file, name.as_deref(), self.messages) {
                        Ok(import) => return self.confirm_import(import, form),
                        Err(explanation) => form.error = Some(explanation),
                    }
                }
            }
            Ok(Ask::Export { group, file }) => {
                let form = Some(Box::new(form));
                self.start(Request::Export { group }, Purpose::Export { form, file });
                return;
            }
            Ok(Ask::RelayJoin {
                code,
                member,
                group,
                link,
            }) => {
                let request = Request::RelayJoin {
                    code,
                    link,
                    member,
                    group,
                };
                return self.ask_relay(request, form, Awaited::Welcome, None);
            }
            Ok(Ask::RelayInvite {
                member,
                group,
                relay,
                seconds,
            }) => return self.invite(form, member, group, relay, seconds),
            Ok(Ask::PhoneFile {
                file,
                member,
                device,
                group,
            }) => return self.add_phone_file(form, &file, member, device, group),
            Ok(Ask::RelayPhone {
                member,
                group,
                relay,
            }) => return self.add_phone(form, member, group, relay),
            Ok(Ask::Change(change)) if form.preview.is_some() => {
                if self.is_asking_already() {
                    form.error = Some(self.texts().password_already_asked.to_owned());
                } else {
                    let purpose = self.change_purpose(&change, Some(Box::new(form)));
                    self.start(Request::Change(change), purpose);
                    return;
                }
            }
            // `loquetd` dit d'abord si l'accès est sensible.
            Ok(Ask::Change(_)) => {
                self.ask_preview(&mut form);
                form.submits = true;
            }
        }
        self.modals.push(Modal::Form(form));
    }

    // ---- Ce que `loquetd` dit de ce qui est écrit

    fn ask_preview(&mut self, form: &mut Form) {
        self.previews.last += 1;
        form.preview = None;
        form.preview_id = self.previews.last;
        self.previews.next = match form.ask() {
            Ok(Ask::Change(change)) => Some((form.preview_id, Request::Preview(change))),
            _ => None,
        };
    }

    pub fn starts_preview(&mut self) -> Option<(u64, Request)> {
        if self.previews.running {
            return None;
        }
        let next = self.previews.next.take();
        self.previews.running = next.is_some();
        next
    }

    pub(super) fn show_preview(&mut self, id: u64, result: Result<Response, String>) {
        self.previews.running = false;
        let result = match result {
            Ok(Response::Preview {
                sensitive,
                password,
            }) => Ok(Preview {
                sensitive,
                password,
            }),
            Ok(Response::Refused(refusal)) => Err(self.explain(&refusal)),
            Ok(_) => Err(self.messages.version_mismatch.to_owned()),
            Err(explanation) => Err(explanation),
        };
        let is_on_top = matches!(self.modals.last(), Some(Modal::Form(_)));
        let mut forms = self.modals.iter_mut().filter_map(|modal| match modal {
            Modal::Form(form) => Some(form),
            _ => None,
        });
        let Some(form) = forms.find(|form| form.preview_id == id) else {
            return;
        };
        let submits = std::mem::take(&mut form.submits);
        match result {
            Ok(preview) => {
                // Un accès sensible découvert maintenant demande une nouvelle validation.
                let is_harmless = preview.sensitive.is_empty();
                form.preview = Some(preview);
                if submits
                    && is_harmless
                    && is_on_top
                    && let Some(Modal::Form(form)) = self.modals.pop()
                {
                    self.validate(form);
                }
            }
            // Pas avant : un nom à moitié tapé est souvent refusé.
            Err(explanation) if submits => form.error = Some(explanation),
            Err(_) => {}
        }
    }

    // ---- Les confirmations

    fn confirm(&mut self, request: Request) {
        let texts = self.texts();
        let (mut verb, mut escape) = (texts.remove, texts.cancel);
        let (question, purpose) = match &request {
            Request::Change(change) => {
                let question = match change {
                    Change::GroupRemove { group } => fill(texts.ask_remove_group, &[group]),
                    Change::MemberRemove { group, member } => {
                        fill(texts.ask_remove_member, &[member, group])
                    }
                    Change::DeviceRemove {
                        member,
                        device,
                        addresses,
                    } if addresses.is_empty() => fill(texts.ask_remove_device, &[device, member]),
                    Change::DeviceRemove {
                        device, addresses, ..
                    } => fill(texts.ask_remove_address, &[&join(addresses), device]),
                    Change::DeviceDetach { device, .. } => fill(texts.ask_detach, &[device]),
                    Change::PermissionRemove(permission) => {
                        let what = self.permission_name(permission);
                        fill(texts.ask_remove_permission, &[&what, &permission.group])
                    }
                    Change::ServiceRemove { service, ports } if ports.is_empty() => {
                        fill(texts.ask_remove_service, &[service])
                    }
                    Change::ServiceRemove { service, .. } => {
                        fill(texts.ask_remove_ports, &[service])
                    }
                    _ => return,
                };
                (question, self.change_purpose(change, None))
            }
            Request::ShareStop { number } => {
                let mut shares = self.board.shares.iter();
                let Some(share) = shares.find(|share| share.number == *number) else {
                    return;
                };
                let question = fill(texts.ask_stop_share, &[share::name(share)]);
                (question, self.stopping(share))
            }
            Request::LinkRemove { link, .. } => {
                let done = fill(texts.link_removed, &[link]);
                let question = fill(texts.ask_remove_link, &[link]);
                (question, Purpose::done(done))
            }
            Request::RelayCancel { member, .. } => {
                (verb, escape) = (texts.cancel_invitation, texts.back);
                let question = match member.as_str() {
                    "" => texts.ask_cancel_join.to_owned(),
                    _ => fill(texts.ask_cancel_invitation, &[member]),
                };
                let done = texts.invitation_cancelled.to_owned();
                (question, Purpose::done(done))
            }
            _ => return,
        };
        self.modals.push(Modal::Confirm(Box::new(Confirm {
            title: texts.confirm_title.to_owned(),
            lines: vec![question],
            verb,
            escape,
            request,
            purpose,
        })));
    }

    /// Le relais ne répond peut-être plus jamais.
    pub(super) fn offer_force(&mut self, link: &str, count: usize) {
        let texts = self.texts();
        let question = fill(texts.ask_force_link, &[&count.to_string(), link]);
        self.show(Modal::Confirm(Box::new(Confirm {
            title: texts.confirm_title.to_owned(),
            lines: vec![question],
            verb: texts.remove_anyway,
            escape: texts.cancel,
            request: Request::LinkRemove {
                link: link.to_owned(),
                force: true,
            },
            purpose: Purpose::done(fill(texts.link_removed, &[link])),
        })));
    }

    /// Un nouveau fichier seulement : rien n'est jamais remplacé.
    pub(super) fn save_export(&mut self, purpose: Purpose, export: &Export) {
        let Purpose::Export { file, .. } = &purpose else {
            return self.fail(purpose, self.messages.version_mismatch);
        };
        let texts = self.texts();
        let path = at_home(file);
        let warnings = export::warnings(export, self.messages);
        let code = export::to_nix(export, &warnings, self.messages);
        let created = OpenOptions::new().write(true).create_new(true).open(&path);
        if let Err(error) = created.and_then(|mut created| writeln!(created, "{code}")) {
            let explanation = match error.kind() {
                io::ErrorKind::AlreadyExists => fill(texts.file_exists, &[&path]),
                _ => format!("{path} : {error}"),
            };
            return self.fail(purpose, &explanation);
        }
        let header = self.messages.export_header;
        let mut lines = vec![fill(texts.exported, &[&path])];
        lines.push(header.replace("{}", &export.group.name));
        lines.extend(warnings);
        self.show(Modal::Message {
            title: fill(texts.export_title, &[&export.group.name]),
            lines,
        });
    }

    fn confirm_import(&mut self, import: import::Import, form: Form) {
        let texts = self.texts();
        let created = (Page::Links, Some(Row::Link(import.link.clone())));
        self.modals.push(Modal::Confirm(Box::new(Confirm {
            title: fill(texts.import_title, &[&import.link]),
            lines: import.summary,
            verb: texts.import,
            escape: texts.cancel,
            request: import.request,
            purpose: Purpose::Manage {
                form: Some(Box::new(form)),
                done: self.messages.link_created.replace("{}", &import.link),
                created: Some(created),
                original: Some(import.path),
            },
        })));
    }

    pub(super) fn confirm_key(&mut self, code: KeyCode, confirm: Confirm) {
        if code == KeyCode::Enter && !self.is_asking_already() {
            self.start(confirm.request, confirm.purpose);
        } else {
            self.modals.push(Modal::Confirm(Box::new(confirm)));
        }
    }

    /// Échap sur le résumé d'un import rend le chemin écrit.
    pub(super) fn dismiss(&mut self, modal: Modal) {
        match modal {
            Modal::Confirm(confirm) => {
                if let Purpose::Manage {
                    form: Some(form), ..
                } = confirm.purpose
                {
                    self.modals.push(Modal::Form(*form));
                }
            }
            Modal::Waiting { id, .. } => self.cancel_wait(id),
            Modal::Phone {
                added, original, ..
            } => self.after_phone(added, original),
            _ => {}
        }
    }

    /// `notes` : ce qu'il faut savoir avant de répondre.
    pub(super) fn offer_deletion(&mut self, path: PathBuf, mut notes: Vec<String>) {
        let texts = self.texts();
        notes.push(import::original_left(&path, self.messages));
        self.show(Modal::Menu(Menu {
            title: texts.original_title.to_owned(),
            notes,
            items: vec![
                Item::new(texts.keep_original, Action::KeepOriginal(path.clone())),
                Item::new(texts.delete_original, Action::DeleteOriginal(path)),
            ],
            at: 0,
        }));
    }

    // ---- Les réponses

    /// Jamais par-dessus la question de la coupure : « Entrée » répondrait à autre chose.
    pub(super) fn show(&mut self, modal: Modal) {
        let is_cutting = matches!(self.modals.last(), Some(Modal::Cut));
        let place = self.modals.len() - usize::from(is_cutting);
        self.modals.insert(place, modal);
    }

    pub(super) fn show_check(&mut self, check: &Check) {
        let answer = check::describe(check, self.messages);
        self.show(Modal::Message {
            title: self.texts().test_title.to_owned(),
            lines: answer.lines().map(str::to_owned).collect(),
        });
    }

    /// Dans une fenêtre à fermer : ce rappel ne reviendra pas.
    pub(super) fn remind(&mut self, removed: &[RemovedMember]) {
        if !removed.is_empty() {
            let lines = removed.iter().map(|member| self.messages.reminder(member));
            self.show(Modal::Message {
                title: self.texts().reminder_title.to_owned(),
                lines: lines.collect(),
            });
        }
    }

    pub(super) fn fail(&mut self, purpose: Purpose, explanation: &str) {
        if !self.give_back(purpose, explanation) {
            self.error(explanation);
        }
    }

    /// Rouvre la fenêtre remplie, pour corriger sans tout retaper. Faux s'il n'y en a pas,
    /// ou si une autre la cache.
    pub(super) fn give_back(&mut self, purpose: Purpose, explanation: &str) -> bool {
        let (Purpose::Manage {
            form: Some(mut form),
            ..
        }
        | Purpose::Share {
            form: Some(mut form),
            ..
        }
        | Purpose::Export {
            form: Some(mut form),
            ..
        }
        | Purpose::PhoneFile {
            form: Some(mut form),
            ..
        }
        | Purpose::Relay {
            form: Some(mut form),
            ..
        }) = purpose
        else {
            return false;
        };
        form.error = Some(explanation.to_owned());
        self.modals.insert(0, Modal::Form(*form));
        self.modals.len() == 1
    }

    /// Comme en ligne de commande, sauf quand la solution est une touche.
    pub(super) fn explain(&self, refusal: &Refusal) -> String {
        match refusal {
            Refusal::UnknownShared(_) => self.texts().shared_gone.to_owned(),
            Refusal::NoLink(group) => fill(self.texts().choose_link_first, &[group]),
            _ => (self.explain_relay(refusal)).unwrap_or_else(|| self.messages.refusal(refusal)),
        }
    }

    fn permission_name(&self, permission: &Permission) -> String {
        let scope = Scope {
            member: permission.member.clone(),
            permission: Some(Reach {
                direction: permission.direction,
                target: permission.target.clone(),
            }),
        };
        scope_name(&scope, self.messages)
    }

    /// Ce qu'il faudra dire et montrer si `loquetd` accepte.
    fn change_purpose(&self, change: &Change, form: Option<Box<Form>>) -> Purpose {
        let texts = self.texts();
        let page = |name: &String| Page::Group {
            is_own: false,
            permanent: false,
            name: name.clone(),
        };
        let part = |member: &Option<String>, permission| {
            Some(Row::Part(Scope {
                member: member.clone(),
                permission,
            }))
        };
        let service_row = |name: &String| (Page::Services, Some(Row::Service(name.clone())));
        let (done, created) = match change {
            Change::GroupAdd { group } => {
                (fill(texts.group_added, &[group]), Some((page(group), None)))
            }
            Change::GroupRename { group, new_name } => (
                fill(texts.renamed, &[group, new_name]),
                Some((page(new_name), None)),
            ),
            Change::GroupLink { group, link } => (fill(texts.link_chosen, &[group, link]), None),
            Change::GroupRemove { group } => (fill(texts.group_removed, &[group]), None),
            Change::MemberAdd { group, member } => (
                fill(texts.member_added, &[member, group]),
                Some((page(group), part(&Some(member.clone()), None))),
            ),
            Change::MemberRemove { group, member } => {
                (fill(texts.member_removed, &[member, group]), None)
            }
            Change::DeviceAdd {
                device, addresses, ..
            } => (fill(texts.device_added, &[device, &join(addresses)]), None),
            Change::DeviceRemove {
                device, addresses, ..
            } if addresses.is_empty() => (fill(texts.device_removed, &[device]), None),
            Change::DeviceRemove {
                device, addresses, ..
            } => (
                fill(texts.address_removed, &[&join(addresses), device]),
                None,
            ),
            Change::DeviceRename {
                device, new_name, ..
            } => (fill(texts.renamed, &[device, new_name]), None),
            Change::DeviceAttach { member, device, .. } => {
                (fill(texts.attached, &[device, member]), None)
            }
            Change::DeviceDetach { device, .. } => (fill(texts.detached, &[device]), None),
            Change::DevicePrefer { device, link, .. } => {
                (fill(texts.preferred, &[device, &link.to_string()]), None)
            }
            Change::MemberPrimary { member, device } => {
                (fill(texts.primary_chosen, &[member, device]), None)
            }
            Change::PermissionAdd(permission) => {
                let reach = Reach {
                    direction: permission.direction,
                    target: permission.target.clone(),
                };
                // Des exclusions donnent plusieurs plages, sans ligne à choisir.
                let created = permission.except.is_empty().then(|| {
                    let row = part(&permission.member, Some(reach));
                    (page(&permission.group), row)
                });
                let what = self.permission_name(permission);
                (fill(texts.permission_added, &[&what]), created)
            }
            Change::PermissionRemove(permission) => {
                let what = self.permission_name(permission);
                (fill(texts.permission_removed, &[&what]), None)
            }
            Change::ServiceAdd { service, .. } => (
                fill(texts.service_saved, &[service]),
                Some(service_row(service)),
            ),
            Change::ServiceRemove { service, ports } if ports.is_empty() => {
                (fill(texts.service_removed, &[service]), None)
            }
            Change::ServiceRemove { service, .. } => (fill(texts.service_saved, &[service]), None),
            Change::ServiceMark { service, sensitive } => {
                let done = if *sensitive {
                    texts.marked
                } else {
                    texts.unmarked
                };
                (fill(done, &[service]), None)
            }
        };
        Purpose::Manage {
            form,
            done,
            created,
            original: None,
        }
    }
}

/// Un nom de fichier sans surprise, quel que soit celui du groupe.
fn export_file(group: &str) -> String {
    let is_plain = |c: char| c.is_alphanumeric() || "-_".contains(c);
    let name: String = group
        .chars()
        .map(|c| if is_plain(c) { c } else { '-' })
        .collect();
    format!("~/loquet-{name}.nix")
}

fn extension(share: &Share) -> Kind {
    Kind::ShareExtend {
        number: share.number,
        opening: share.opening,
        name: share::name(share).to_owned(),
    }
}
