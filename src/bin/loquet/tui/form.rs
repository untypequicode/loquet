//! Les fenêtres où l'on écrit ou choisit. Elles donnent les mêmes demandes que la ligne
//! de commande, et lisent ports, adresses et exclusions avec le même code.

use std::net::IpAddr;

use loquet::{
    check::Question,
    protocol::{
        Change, Direction, Exclusion, Permission, PortRange, Protocol, Recipient, SharedDevice,
        Target,
    },
};

use super::text::Texts;
use crate::args::{self, UsageError};

/// Bien plus que le plus long des chemins.
const MAX_LENGTH: usize = 4096;

pub struct Form {
    pub kind: Kind,
    pub title: String,
    /// Ce qu'il faut savoir avant de valider.
    pub notes: Vec<String>,
    pub fields: Vec<Field>,
    /// Le champ actif.
    pub at: usize,
    pub error: Option<String>,
    /// Ce que `loquetd` dit de ce qui est écrit. Absent s'il n'a pas encore répondu.
    pub preview: Option<Preview>,
    /// Le numéro de la question posée à `loquetd` sur ce qui est écrit.
    pub preview_id: u64,
    /// Validé, mais `loquetd` n'a pas encore dit si l'accès est sensible.
    pub submits: bool,
}

#[derive(Clone)]
pub enum Kind {
    GroupAdd,
    GroupRename {
        group: String,
    },
    MemberAdd {
        group: String,
    },
    DeviceAdd {
        member: String,
    },
    AddressAdd {
        member: String,
        device: String,
    },
    DeviceRename {
        member: String,
        device: String,
    },
    GroupLink {
        group: String,
    },
    /// `member` : celui qui est choisi d'avance.
    Permission {
        group: String,
        member: Option<String>,
        target: Wanted,
    },
    /// Les appareils proposés, dans l'ordre du choix.
    DeviceAttach {
        shared: Vec<SharedDevice>,
        /// Celui qui est choisi d'avance.
        at: usize,
        member: Option<String>,
        device: String,
    },
    ServiceAdd,
    PortsAdd {
        service: String,
    },
    Import,
    Check,
    Export {
        group: String,
    },
    RelayJoin,
    /// Inviter quelqu'un, ou ajouter son téléphone.
    RelayGuest {
        is_phone: bool,
        /// Les relais proposés, dans l'ordre du choix.
        relays: Vec<String>,
        /// Celui qui est choisi d'avance.
        at: usize,
        member: Option<String>,
        group: Option<String>,
    },
    /// Un téléphone, d'après le fichier de sa box.
    PhoneFile {
        member: Option<String>,
    },
    /// Avec qui partager, dans l'ordre du choix.
    Share {
        with: Vec<Recipient>,
    },
    ShareExtend {
        number: u64,
        opening: u64,
        name: String,
    },
}

/// Ce que vise une nouvelle autorisation.
#[derive(Clone)]
pub enum Wanted {
    /// Le port ou la plage est à écrire.
    Ports(Protocol),
    Service(String),
    Everything,
}

#[derive(Default)]
pub struct Preview {
    pub sensitive: Vec<String>,
    pub password: bool,
}

pub struct Field {
    pub label: &'static str,
    /// Un exemple, montré tant que rien n'est écrit.
    pub hint: &'static str,
    pub is_optional: bool,
    /// Ce que Loquet y a écrit. Il ne le change plus dès que quelqu'un d'autre y écrit.
    suggested: String,
    pub input: Input,
}

pub enum Input {
    Text(Text),
    Choice { options: Vec<String>, at: usize },
}

/// Une ligne de texte et la place du curseur, en octets.
#[derive(Default)]
pub struct Text {
    text: String,
    cursor: usize,
}

/// Ce que demande la fenêtre une fois remplie.
pub enum Ask {
    Change(Change),
    Check(Question),
    Import {
        file: String,
        name: Option<String>,
    },
    Share {
        path: String,
        with: Recipient,
        seconds: u64,
    },
    ShareExtend {
        number: u64,
        opening: u64,
        seconds: u64,
    },
    /// Le fichier où écrire le code NixOS du groupe.
    Export {
        group: String,
        file: String,
    },
    RelayJoin {
        code: String,
        member: Option<String>,
        group: Option<String>,
        link: Option<String>,
    },
    RelayInvite {
        member: String,
        group: Option<String>,
        relay: String,
        seconds: u32,
    },
    PhoneFile {
        file: String,
        member: String,
        device: String,
        group: String,
    },
    RelayPhone {
        member: String,
        group: Option<String>,
        relay: String,
    },
}

pub enum Problem {
    /// Ce champ est vide.
    Empty(&'static str),
    Usage(UsageError),
}

impl From<UsageError> for Problem {
    fn from(error: UsageError) -> Self {
        Self::Usage(error)
    }
}

impl Field {
    pub fn text(label: &'static str, hint: &'static str, text: &str) -> Self {
        Self {
            label,
            hint,
            is_optional: false,
            suggested: String::new(),
            input: Input::Text(Text {
                text: text.to_owned(),
                cursor: text.len(),
            }),
        }
    }

    pub fn optional(self) -> Self {
        Self {
            is_optional: true,
            ..self
        }
    }

    pub fn choice(label: &'static str, options: Vec<String>, at: usize) -> Self {
        Self {
            label,
            hint: "",
            is_optional: false,
            suggested: String::new(),
            input: Input::Choice { options, at },
        }
    }
}

impl Text {
    /// Le texte avant et après le curseur.
    pub fn parts(&self) -> (&str, &str) {
        self.text.split_at(self.cursor)
    }

    /// Vrai si le texte a changé.
    fn edit(&mut self, edit: Edit) -> bool {
        let (previous, next) = (self.previous(), self.next());
        match edit {
            Edit::Insert(text) if self.text.len() + text.len() <= MAX_LENGTH => {
                self.text.insert_str(self.cursor, text);
                self.cursor += text.len();
                return true;
            }
            Edit::Insert(_) => {}
            Edit::Backspace => {
                self.text.replace_range(previous..self.cursor, "");
                self.cursor = previous;
                return true;
            }
            Edit::Delete => {
                self.text.replace_range(self.cursor..next, "");
                return true;
            }
            Edit::Left => self.cursor = previous,
            Edit::Right => self.cursor = next,
            Edit::Home => self.cursor = 0,
            Edit::End => self.cursor = self.text.len(),
        }
        false
    }

    fn previous(&self) -> usize {
        let last = self.parts().0.chars().next_back();
        self.cursor - last.map_or(0, char::len_utf8)
    }

    fn next(&self) -> usize {
        let first = self.parts().1.chars().next();
        self.cursor + first.map_or(0, char::len_utf8)
    }
}

/// Une touche qui agit sur le champ actif.
pub enum Edit<'a> {
    Insert(&'a str),
    Backspace,
    Delete,
    Left,
    Right,
    Home,
    End,
}

impl Form {
    pub fn new(kind: Kind, title: String, fields: Vec<Field>) -> Self {
        Self {
            kind,
            title,
            notes: Vec::new(),
            fields,
            at: 0,
            error: None,
            preview: None,
            preview_id: 0,
            submits: false,
        }
    }

    /// Vrai si une lettre tapée s'écrit dans le champ actif.
    pub fn takes_text(&self) -> bool {
        let field = self.fields.get(self.at);
        field.is_some_and(|field| matches!(field.input, Input::Text(_)))
    }

    /// Vrai si le contenu a changé.
    pub fn edit(&mut self, edit: Edit) -> bool {
        match self.fields.get_mut(self.at).map(|field| &mut field.input) {
            None => false,
            Some(Input::Text(line)) => line.edit(edit),
            Some(Input::Choice { options, at }) => {
                let step = match edit {
                    Edit::Right => 1,
                    Edit::Left => options.len() - 1,
                    _ => return false,
                };
                *at = (*at + step) % options.len();
                true
            }
        }
    }

    /// Remplace tout le texte de ce champ.
    pub fn rewrite(&mut self, index: usize, text: &str) {
        if let Some(Input::Text(line)) = self.fields.get_mut(index).map(|field| &mut field.input) {
            text.clone_into(&mut line.text);
            line.cursor = text.len();
        }
    }

    /// Remplit ce champ, sauf si quelqu'un y a écrit autre chose.
    pub fn suggest(&mut self, index: usize, text: String) {
        if self.written(index) == self.fields[index].suggested {
            self.rewrite(index, &text);
            self.fields[index].suggested = text;
        }
    }

    pub fn written(&self, index: usize) -> String {
        match &self.fields[index].input {
            Input::Text(line) => line.text.clone(),
            Input::Choice { options, at } => options[*at].clone(),
        }
    }

    /// Rien si ce champ facultatif est vide.
    fn optional(&self, index: usize) -> Option<String> {
        Some(self.written(index).trim().to_owned()).filter(|text| !text.is_empty())
    }

    fn chosen(&self, index: usize) -> usize {
        match &self.fields[index].input {
            Input::Text(_) => 0,
            Input::Choice { at, .. } => *at,
        }
    }

    /// Des ports ou des adresses, séparés par des espaces ou des virgules.
    fn words(&self, index: usize) -> Vec<String> {
        let text = self.written(index);
        let words = text.split([' ', ',', ';']);
        let words = words.filter(|word| !word.is_empty());
        words.map(str::to_owned).collect()
    }

    /// Le nom d'un service peut contenir des espaces : seule la virgule sépare.
    fn exclusions(&self, index: usize) -> Vec<Exclusion> {
        let text = self.written(index);
        let words = text.split(',').map(str::trim);
        let words = words.filter(|word| !word.is_empty());
        words.map(|word| args::exclusion(word.to_owned())).collect()
    }

    fn ports(&self, first: usize) -> Result<Vec<(Protocol, PortRange)>, Problem> {
        let mut ports = Vec::new();
        for (index, protocol) in [(first, Protocol::Tcp), (first + 1, Protocol::Udp)] {
            for word in self.words(index) {
                ports.push((protocol, args::port_range(word)?));
            }
        }
        if ports.is_empty() {
            return Err(Problem::Usage(UsageError::MissingArgument));
        }
        Ok(ports)
    }

    /// L'appareil partagé choisi.
    pub fn shared(&self) -> Option<&SharedDevice> {
        match &self.kind {
            Kind::DeviceAttach { shared, .. } => shared.get(self.chosen(1)),
            _ => None,
        }
    }

    /// Le sens choisi pour une autorisation.
    pub fn direction(&self) -> Direction {
        match self.kind {
            Kind::Permission {
                target: Wanted::Everything,
                ..
            } => Direction::Outgoing,
            _ if self.chosen(1) == 0 => Direction::Incoming,
            _ => Direction::Outgoing,
        }
    }

    /// Le membre seul concerné par une autorisation.
    pub fn only_member(&self) -> Option<String> {
        let is_for_all = self.fields.is_empty() || self.chosen(0) == 0;
        (!is_for_all).then(|| self.written(0))
    }

    pub fn ask(&self) -> Result<Ask, Problem> {
        for (index, field) in self.fields.iter().enumerate() {
            if !field.is_optional && self.written(index).is_empty() {
                return Err(Problem::Empty(field.label));
            }
        }
        Ok(Ask::Change(match &self.kind {
            Kind::GroupAdd => Change::GroupAdd {
                group: self.written(0),
            },
            Kind::GroupRename { group } => Change::GroupRename {
                group: group.clone(),
                new_name: self.written(0),
            },
            Kind::GroupLink { group } => Change::GroupLink {
                group: group.clone(),
                link: self.written(0),
            },
            Kind::MemberAdd { group } => Change::MemberAdd {
                group: group.clone(),
                member: self.written(0),
            },
            Kind::DeviceAdd { member } => Change::DeviceAdd {
                member: member.clone(),
                device: self.written(0),
                addresses: self.addresses(1)?,
            },
            Kind::AddressAdd { member, device } => Change::DeviceAdd {
                member: member.clone(),
                device: device.clone(),
                addresses: self.addresses(0)?,
            },
            Kind::DeviceAttach { shared, .. } => Change::DeviceAttach {
                member: self.written(0),
                shared: shared[self.chosen(1)].id.clone(),
                device: self.written(2),
            },
            Kind::DeviceRename { member, device } => Change::DeviceRename {
                member: member.clone(),
                device: device.clone(),
                new_name: self.written(0),
            },
            Kind::Permission { group, target, .. } => {
                let mut except = Vec::new();
                let target = match target {
                    Wanted::Ports(protocol) => {
                        except = self.exclusions(3);
                        let range = args::port_range(self.written(2).trim().to_owned())?;
                        Target::Ports(*protocol, range)
                    }
                    Wanted::Service(name) => Target::Service(name.clone()),
                    Wanted::Everything => Target::All,
                };
                Change::PermissionAdd(Permission {
                    group: group.clone(),
                    member: self.only_member(),
                    direction: self.direction(),
                    target,
                    except,
                })
            }
            Kind::ServiceAdd => Change::ServiceAdd {
                service: self.written(0),
                ports: self.ports(1)?,
                except: self.exclusions(3),
            },
            Kind::PortsAdd { service } => Change::ServiceAdd {
                service: service.clone(),
                ports: self.ports(0)?,
                except: self.exclusions(2),
            },
            Kind::Import => {
                let name = self.written(1);
                return Ok(Ask::Import {
                    file: self.written(0),
                    name: (!name.is_empty()).then_some(name),
                });
            }
            Kind::Share { with } => {
                return Ok(Ask::Share {
                    path: self.written(0).trim().to_owned(),
                    with: with[self.chosen(1)].clone(),
                    seconds: args::duration(self.written(2).trim().to_owned())?,
                });
            }
            Kind::ShareExtend {
                number, opening, ..
            } => {
                return Ok(Ask::ShareExtend {
                    number: *number,
                    opening: *opening,
                    seconds: args::duration(self.written(0).trim().to_owned())?,
                });
            }
            Kind::Export { group } => {
                return Ok(Ask::Export {
                    group: group.clone(),
                    file: self.written(0).trim().to_owned(),
                });
            }
            Kind::PhoneFile { .. } => {
                let written = |index| self.written(index).trim().to_owned();
                return Ok(Ask::PhoneFile {
                    file: written(0),
                    member: written(1),
                    device: written(2),
                    group: written(3),
                });
            }
            Kind::RelayJoin => {
                return Ok(Ask::RelayJoin {
                    // Copié depuis un message, il peut arriver coupé en plusieurs lignes.
                    code: self.written(0).split_whitespace().collect(),
                    member: self.optional(1),
                    group: self.optional(2),
                    link: self.optional(3),
                });
            }
            Kind::RelayGuest {
                is_phone, relays, ..
            } => {
                let member = self.written(0).trim().to_owned();
                let group = self.optional(1);
                // Le choix n'est montré que s'il y en a plusieurs.
                let relay = |index| match relays.as_slice() {
                    [only] => only.clone(),
                    _ => self.written(index),
                };
                return Ok(if *is_phone {
                    Ask::RelayPhone {
                        member,
                        group,
                        relay: relay(2),
                    }
                } else {
                    let seconds = args::duration(self.written(2).trim().to_owned())?;
                    Ask::RelayInvite {
                        member,
                        group,
                        relay: relay(3),
                        seconds: args::lifetime(seconds)?,
                    }
                });
            }
            Kind::Check => {
                return Ok(Ask::Check(Question {
                    member: self.written(0),
                    protocol: match self.chosen(1) {
                        0 => Protocol::Tcp,
                        _ => Protocol::Udp,
                    },
                    port: args::port(self.written(2).trim().to_owned())?,
                }));
            }
        }))
    }

    fn addresses(&self, index: usize) -> Result<Vec<IpAddr>, Problem> {
        let words = self.words(index);
        if words.is_empty() {
            return Err(Problem::Empty(self.fields[index].label));
        }
        Ok(args::addresses(words.into_iter())?)
    }
}

/// Les champs d'une fenêtre qui ne dépendent pas des groupes.
pub fn plain_fields(kind: &Kind, texts: &Texts) -> Vec<Field> {
    let name = |text: &str| Field::text(texts.name, "", text);
    let addresses = || Field::text(texts.addresses, texts.addresses_hint, "");
    let ports = || {
        [
            Field::text("TCP", texts.ports_hint, "").optional(),
            Field::text("UDP", texts.ports_hint, "").optional(),
            Field::text(texts.except, texts.except_hint, "").optional(),
        ]
    };
    match kind {
        Kind::GroupAdd | Kind::MemberAdd { .. } => vec![name("")],
        Kind::GroupRename { group } => vec![name(group)],
        Kind::DeviceRename { device, .. } => vec![name(device)],
        Kind::DeviceAdd { .. } => vec![name(""), addresses()],
        Kind::AddressAdd { .. } => vec![addresses()],
        Kind::ServiceAdd => std::iter::once(name("")).chain(ports()).collect(),
        Kind::PortsAdd { .. } => ports().into(),
        Kind::Import => vec![
            Field::text(texts.file, texts.file_hint, ""),
            Field::text(texts.link_name, texts.link_name_hint, "").optional(),
        ],
        Kind::PhoneFile { member } => vec![
            Field::text(texts.file, texts.phone_file_hint, ""),
            Field::text(
                texts.who,
                texts.their_name_hint,
                member.as_deref().unwrap_or_default(),
            ),
            Field::text(texts.device, "", ""),
            Field::text(texts.group, "", ""),
        ],
        Kind::RelayJoin => vec![
            Field::text(texts.code, texts.code_hint, ""),
            Field::text(texts.their_name, texts.inviter_name_hint, "").optional(),
            Field::text(texts.group, texts.group_hint, "").optional(),
            Field::text(texts.link, texts.new_link_hint, "").optional(),
        ],
        Kind::RelayGuest {
            is_phone,
            relays,
            at,
            member,
            group,
        } => {
            let member = member.as_deref().unwrap_or_default();
            let group = group.as_deref().unwrap_or_default();
            let mut fields = vec![
                Field::text(texts.their_name, texts.their_name_hint, member),
                Field::text(texts.group, texts.group_hint, group).optional(),
            ];
            if !is_phone {
                fields.push(Field::text(texts.time, texts.time_hint, "24h"));
            }
            if relays.len() > 1 {
                fields.push(Field::choice(texts.relay, relays.clone(), *at));
            }
            fields
        }
        Kind::ShareExtend { .. } => vec![Field::text(texts.time, texts.time_hint, "30min")],
        Kind::GroupLink { .. }
        | Kind::Share { .. }
        | Kind::DeviceAttach { .. }
        | Kind::Permission { .. }
        | Kind::Export { .. }
        | Kind::Check => Vec::new(),
    }
}
