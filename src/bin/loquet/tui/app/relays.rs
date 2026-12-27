//! Les relais : en rejoindre un, inviter quelqu'un, ajouter un téléphone, et attendre leur
//! réponse sans figer l'interface.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use loquet::protocol::{PhoneLink, Progress, Refusal, RelayInfo, Request};
use loquet_control::Ticket;
use x25519_dalek::StaticSecret;

use super::{
    App, Modal, Page, Purpose, Row,
    manage::{Action, Item, Menu},
};
use crate::{
    phone::{self, Shown},
    relay::{self, Awaited},
    tui::{
        form::{Form, Kind},
        text::fill,
    },
};

/// Ce qu'il faut attendre d'un relais, dans un autre fil.
pub struct Follow {
    pub id: u64,
    pub ticket: Ticket,
    pub awaited: Awaited,
    pub stop: Arc<AtomicBool>,
}

/// Ce que l'interface en fera.
pub(super) struct Wait {
    id: u64,
    ticket: Ticket,
    awaited: Awaited,
    stop: Arc<AtomicBool>,
    form: Option<Box<Form>>,
    secret: Option<StaticSecret>,
}

impl App {
    // ---- Ce qui est affiché

    /// Chaque relais, puis ceux dont on attend la réponse.
    pub(super) fn relay_rows(&self) -> impl Iterator<Item = Row> {
        self.board.relays.iter().flat_map(|relay| {
            let guests = relay.invited.iter().chain(&relay.joining);
            let guests = guests.map(|guest| Row::Guest {
                relay: relay.link.clone(),
                member: guest.member.clone(),
            });
            std::iter::once(Row::Relay(relay.link.clone())).chain(guests)
        })
    }

    fn relay(&self, link: &str) -> Option<&RelayInfo> {
        self.board.relays.iter().find(|relay| relay.link == link)
    }

    /// Le relais du groupe affiché.
    pub(super) fn relay_here(&self) -> Option<&RelayInfo> {
        let entry = self.current()?;
        self.relay(entry.group.link.as_deref()?)
            .filter(|_| !entry.group.permanent)
    }

    // ---- Les menus et les fenêtres

    pub(super) fn relay_menu(&self, link: String) -> Menu {
        let texts = self.texts();
        let removal = Request::LinkRemove {
            link: link.clone(),
            force: false,
        };
        let details = self.relay(&link).map(|relay| {
            let address = relay.address.map(|address| address.to_string());
            format!("{} · {}", address.unwrap_or_default(), relay.endpoint)
        });
        Menu {
            title: link,
            notes: details.into_iter().collect(),
            items: vec![
                Item::new(texts.invite, Action::Fill(self.guest(false, None))),
                Item::new(texts.add_phone, Action::Fill(self.guest(true, None))),
                Item::new(texts.remove_it, Action::Confirm(removal)),
            ],
            at: 0,
        }
    }

    pub(super) fn guest_menu(&self, member: String) -> Menu {
        let texts = self.texts();
        let guest = |relay: &RelayInfo| {
            let invited = relay.invited.iter().find(|guest| guest.member == member);
            let joining = relay.joining.iter().find(|guest| guest.member == member);
            invited
                .map(|guest| relay::describe_invited(guest, self.messages))
                .or_else(|| joining.map(|guest| relay::describe_joining(guest, self.messages)))
        };
        Menu {
            title: match member.is_empty() {
                true => texts.relays_page.to_owned(),
                false => member.clone(),
            },
            notes: self
                .board
                .relays
                .iter()
                .find_map(guest)
                .into_iter()
                .collect(),
            items: vec![Item::new(
                texts.cancel_invitation,
                Action::Confirm(cancellation(member)),
            )],
            at: 0,
        }
    }

    /// Inviter, ou ajouter un téléphone, avec le relais et le groupe affichés choisis d'avance.
    pub(super) fn guest(&self, is_phone: bool, member: Option<String>) -> Kind {
        let relays: Vec<String> = self.board.relays.iter().map(|r| r.link.clone()).collect();
        let here = match self.chosen() {
            Some(Row::Relay(link) | Row::Guest { relay: link, .. }) => Some(link),
            _ => self.relay_here().map(|relay| relay.link.clone()),
        };
        let at = relays.iter().position(|link| Some(link) == here.as_ref());
        let group = match self.page() {
            Page::Group { name, .. } if self.relay_here().is_some() => Some(name),
            _ => None,
        };
        Kind::RelayGuest {
            is_phone,
            relays,
            at: at.unwrap_or(0),
            member,
            group,
        }
    }

    pub(super) fn guest_notes(&self, is_phone: bool) -> Vec<String> {
        let texts = self.texts();
        let note = if is_phone {
            texts.phone_note
        } else {
            texts.invite_note
        };
        let mut notes = vec![note.to_owned()];
        if !is_phone && self.board.relays.iter().all(|relay| !relay.admin) {
            notes.push(self.messages.only_known.to_owned());
        }
        notes
    }

    // ---- Les demandes

    pub(super) fn invite(
        &mut self,
        form: Form,
        member: String,
        group: Option<String>,
        relay: String,
        seconds: u32,
    ) {
        let request = Request::RelayInvite {
            member: member.clone(),
            group,
            relay: Some(relay),
            seconds,
            phone: None,
        };
        self.ask_relay(request, form, Awaited::Code(member), None);
    }

    /// La clé du téléphone est créée ici, et n'est jamais écrite.
    pub(super) fn add_phone(
        &mut self,
        mut form: Form,
        member: String,
        group: Option<String>,
        relay: String,
    ) {
        match phone::request(member.clone(), group, Some(relay)) {
            Ok((request, secret)) => {
                self.ask_relay(request, form, Awaited::Phone(member), Some(secret));
            }
            Err(explanation) => {
                form.error = Some(explanation);
                self.modals.push(Modal::Form(form));
            }
        }
    }

    pub(super) fn ask_relay(
        &mut self,
        request: Request,
        mut form: Form,
        awaited: Awaited,
        secret: Option<StaticSecret>,
    ) {
        if self.is_asking_already() {
            form.error = Some(self.texts().password_already_asked.to_owned());
            self.modals.push(Modal::Form(form));
            return;
        }
        let purpose = Purpose::Relay {
            form: Some(Box::new(form)),
            awaited,
            secret,
        };
        self.start(request, purpose);
    }

    // ---- L'attente

    pub(super) fn wait_for_relay(&mut self, ticket: Ticket, purpose: Purpose) {
        let Purpose::Relay {
            form,
            awaited,
            secret,
        } = purpose
        else {
            return self.fail(purpose, self.messages.version_mismatch);
        };
        self.last_job += 1;
        let id = self.last_job;
        let stop: Arc<AtomicBool> = Arc::default();
        self.follows.push(Follow {
            id,
            ticket,
            awaited: awaited.clone(),
            stop: Arc::clone(&stop),
        });
        self.show(Modal::Waiting {
            id,
            may_go_on: matches!(awaited, Awaited::Welcome),
        });
        self.waits.push(Wait {
            id,
            ticket,
            awaited,
            stop,
            form,
            secret,
        });
    }

    /// Ne plus attendre, sans rien annuler : `loquetd` finit seul.
    pub(super) fn let_be(&mut self, id: u64) {
        if let Some(wait) = self.forget_wait(id) {
            wait.stop.store(true, Ordering::SeqCst);
            self.info(self.texts().in_background);
        }
    }

    /// Échap pendant l'attente.
    pub(super) fn cancel_wait(&mut self, id: u64) {
        let Some(wait) = self.waits.iter().find(|wait| wait.id == id) else {
            return;
        };
        wait.stop.store(true, Ordering::SeqCst);
        // L'autre fil annule ce qui est donné, et dit si le téléphone était déjà ajouté.
        if !matches!(wait.awaited, Awaited::Welcome) {
            self.info(self.texts().cancelling);
            return;
        }
        let request = Request::RelayCancel {
            member: String::new(),
            only: Some(wait.ticket),
        };
        self.forget_wait(id);
        let done = self.texts().invitation_cancelled.to_owned();
        self.start(request, Purpose::done(done));
    }

    fn forget_wait(&mut self, id: u64) -> Option<Wait> {
        let index = self.waits.iter().position(|wait| wait.id == id)?;
        Some(self.waits.remove(index))
    }

    pub(super) fn finish_wait(&mut self, id: u64, result: Result<Progress, String>) {
        let Some(wait) = self.forget_wait(id) else {
            return;
        };
        self.modals
            .retain(|modal| !matches!(modal, Modal::Waiting { id: shown, .. } if *shown == id));
        self.refresh.needed = true;
        self.notice = None;
        let (texts, messages) = (self.texts(), self.messages);
        let explanation = match (result, &wait.awaited) {
            (Ok(Progress::Ready { code, only_known }), Awaited::Code(member)) => {
                let member = member.clone();
                return self.show(Modal::Code {
                    member,
                    code,
                    only_known,
                });
            }
            (Ok(Progress::Phone(link)), Awaited::Phone(member)) => {
                let member = member.clone();
                return self.show_phone(&link, &member, wait);
            }
            (
                Ok(Progress::Joined {
                    link,
                    member,
                    admin,
                }),
                _,
            ) => {
                let mut lines = vec![match member {
                    Some(member) => fill(texts.member_joined, &[&member]),
                    None => messages.joined_relay.replace("{}", &link),
                }];
                if admin {
                    lines.push(texts.may_invite_now.to_owned());
                }
                self.created = Some((Page::Relays, Some(Row::Relay(link))));
                return self.show(Modal::Message {
                    title: texts.welcome_title.to_owned(),
                    lines,
                });
            }
            (Ok(Progress::Contacting), _) if wait.stop.load(Ordering::SeqCst) => {
                return self.info(texts.invitation_cancelled);
            }
            (Ok(progress @ (Progress::Waiting | Progress::Contacting)), Awaited::Welcome) => {
                let line = match progress {
                    Progress::Waiting => texts.inviter_quiet,
                    _ => texts.relay_quiet,
                };
                return self.show(Modal::Message {
                    title: texts.join_title.to_owned(),
                    lines: vec![line.to_owned()],
                });
            }
            (Ok(Progress::Contacting), Awaited::Phone(_)) => messages.phone_silent.to_owned(),
            (Ok(Progress::Contacting), _) => messages.relay_silent.to_owned(),
            (Ok(Progress::Failed(failure)), _) => {
                relay::describe_failure(&failure, messages).to_owned()
            }
            (Ok(_), _) => messages.version_mismatch.to_owned(),
            (Err(explanation), _) => explanation,
        };
        let purpose = Purpose::Relay {
            form: wait.form,
            awaited: wait.awaited,
            secret: None,
        };
        self.fail(purpose, &explanation);
    }

    fn show_phone(&mut self, link: &PhoneLink, member: &str, wait: Wait) {
        let added = fill(self.texts().phone_added, &[&link.device, member, member]);
        let secret = wait.secret.as_ref();
        let shown = secret.map(|secret| Shown::of(link, secret, member, self.messages));
        match shown {
            Some(Ok(shown)) => self.show(Modal::Phone {
                shown,
                added,
                original: None,
            }),
            Some(Err(error)) => self.error(format!("{error}. {added}")),
            None => self.error(added),
        }
    }

    /// Le QR code est effacé : ce qu'il faut savoir s'il n'a pas été lu.
    pub(super) fn after_phone(&mut self, added: String, original: Option<PathBuf>) {
        if let Some(original) = original {
            return self.offer_deletion(original, vec![added]);
        }
        self.show(Modal::Message {
            title: self.texts().phone_title.to_owned(),
            lines: vec![added],
        });
    }

    /// Comme en ligne de commande, sauf quand la solution est une touche ou un champ.
    pub(super) fn explain_relay(&self, refusal: &Refusal) -> Option<String> {
        match refusal {
            Refusal::OtherLink(group) => Some(fill(self.texts().other_link, &[group])),
            _ => None,
        }
    }
}

pub(super) fn cancellation(member: String) -> Request {
    Request::RelayCancel { member, only: None }
}
