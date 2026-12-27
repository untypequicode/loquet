//! Ajouter un téléphone : par un relais, ou avec le fichier que lui a donné une box.

use std::fs;

use loquet::protocol::{Group, PhoneRoute};

use super::{
    App, Modal, Page, Purpose,
    manage::{Action, Item, Menu},
};
use crate::{
    phone::{PhoneFile, groups_on},
    share::path::at_home,
    tui::{
        form::{Form, Kind},
        text::fill,
    },
};

/// Les champs de la fenêtre, dans l'ordre.
const FILE: usize = 0;
const MEMBER: usize = 1;
const DEVICE: usize = 2;
const GROUP: usize = 3;

impl App {
    /// Rien si ce PC n'a ni relais, ni lien vers une box.
    pub(super) fn phone_item(
        &self,
        label: impl Into<String>,
        member: Option<String>,
    ) -> Option<Item> {
        let is_possible = self.has_server() || !self.board.relays.is_empty();
        is_possible.then(|| Item::new(label, Action::Phone(member)))
    }

    /// Un lien vers une box ou un serveur, qui n'est pas un relais.
    fn has_server(&self) -> bool {
        self.board.links.iter().any(|link| !link.relay)
    }

    /// Demande par où, s'il y a le choix. Pour un membre, le lien de son groupe le dit.
    pub(super) fn ask_phone(&mut self, member: Option<String>) {
        let texts = self.texts();
        let by_file = Kind::PhoneFile {
            member: member.clone(),
        };
        let by_relay = self.guest(true, member.clone());
        let has_relay = !self.board.relays.is_empty();
        let is_settled = member.is_some() && self.relay_here().is_some();
        if is_settled || !self.has_server() {
            return self.act(Action::Fill(by_relay));
        }
        if !has_relay {
            return self.act(Action::Fill(by_file));
        }
        self.modals.push(Modal::Menu(Menu {
            title: texts.phone_title.to_owned(),
            notes: Vec::new(),
            items: vec![
                Item::new(texts.phone_by_file, Action::Fill(by_file)),
                Item::new(texts.phone_by_relay, Action::Fill(by_relay)),
            ],
            at: 0,
        }));
    }

    fn groups(&self) -> Vec<&Group> {
        let entries = self.board.entries.iter().filter(|entry| !entry.is_own);
        entries.map(|entry| &entry.group).collect()
    }

    /// Ouvrir un tube gèlerait l'interface jusqu'à ce que quelqu'un y écrive.
    pub(super) fn read_phone(&self, file: &str) -> Result<PhoneFile, String> {
        let file = at_home(file);
        if fs::metadata(&file).is_ok_and(|metadata| !metadata.is_file()) {
            return Err(fill(self.texts().not_a_file, &[&file]));
        }
        PhoneFile::read(&file, self.messages)
    }

    /// Propose l'appareil et le groupe d'après le fichier et la personne, sans toucher à ce que
    /// quelqu'un a écrit lui-même.
    pub(super) fn suggest(&self, form: &mut Form) {
        if !matches!(form.kind, Kind::PhoneFile { .. }) {
            return;
        }
        let texts = self.texts();
        let groups = self.groups();
        let member = form.written(MEMBER).trim().to_owned();
        let phone = self.read_phone(form.written(FILE).trim()).ok();
        let (mut device, mut group) = (String::new(), String::new());
        form.notes = vec![texts.phone_file_note.to_owned()];
        if let Some(phone) = &phone {
            if !member.is_empty() {
                device = phone.device(&member, &groups);
            }
            let here = match self.page() {
                Page::Group { name, .. } => Some(name),
                _ => None,
            };
            if let Some(link) = phone.link(here.as_deref(), &self.board.links, &groups) {
                let possible = groups_on(&link.name, &groups);
                let here = here.filter(|here| possible.contains(here));
                match (here, possible.as_slice()) {
                    (Some(here), _) => group = here,
                    (None, [only]) => group.clone_from(only),
                    (None, several) => {
                        let several = several.join(", ");
                        form.notes.push(fill(texts.phone_choose_group, &[&several]));
                    }
                }
                form.notes.push(fill(texts.phone_link, &[&link.name]));
            }
        }
        form.suggest(DEVICE, device);
        form.suggest(GROUP, group);
    }

    pub(super) fn add_phone_file(
        &mut self,
        mut form: Form,
        file: &str,
        member: String,
        device: String,
        group: String,
    ) {
        let phone = self.read_phone(file).and_then(|phone| {
            let link = phone.link(Some(&group), &self.board.links, &self.groups());
            let link = link.ok_or(self.messages.phone_unknown_server)?;
            let request = phone.request(member.clone(), device.clone(), group, &link.name);
            Ok((phone, request))
        });
        let problem = match phone {
            Err(explanation) => explanation,
            Ok(_) if self.is_asking_already() => self.texts().password_already_asked.to_owned(),
            Ok((phone, request)) => {
                let purpose = Purpose::PhoneFile {
                    form: Some(Box::new(form)),
                    phone: Box::new(phone),
                    member,
                    device,
                };
                return self.start(request, purpose);
            }
        };
        form.error = Some(problem);
        self.modals.push(Modal::Form(form));
    }

    pub(super) fn show_phone_file(&mut self, purpose: Purpose, route: &PhoneRoute) {
        let Purpose::PhoneFile {
            phone,
            member,
            device,
            ..
        } = purpose
        else {
            return self.fail(purpose, self.messages.version_mismatch);
        };
        self.notice = None;
        let texts = self.texts();
        let added = fill(texts.phone_file_added, &[&device, &member, &member]);
        match phone.shown(route, &member, self.messages) {
            Ok(shown) => self.show(Modal::Phone {
                shown,
                added,
                original: Some(phone.path),
            }),
            Err(error) => self.error(format!("{error}. {added}")),
        }
    }
}
