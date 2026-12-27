//! Les relais rejoints par une invitation, et ce que ce PC leur demande. Voir l'ADR 9.
//!
//! Rien ici ne parle au réseau : [`crate::relay_sync`] porte les demandes et rapporte les
//! réponses, sans droits. Elles viennent d'une autre machine et sont toutes vérifiées ici.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use loquet::{
    protocol::{
        Change, ConflictKind, PhoneLink, Progress, Refusal, RelayFailure, RelayGuest, RelayInfo,
        RelayTask, Request, is_valid_name,
    },
    wireguard::{self, Endpoint, LINK_PREFIX, SecretKey, WireguardConfig, link_name},
};
use loquet_control::{
    Acceptance, Answer, Arrival, Context, Invitation, Inviter, Joining, Key, PORT, REPLY_LIFETIME,
    Request as Ask, Sealed, Secret, Ticket, is_neighbor,
};
use serde::{Deserialize, Serialize};

use crate::{
    Service, State,
    approval::Approval,
    imports::{self, Imported},
    network::Network,
    openings::now,
    store::Store,
};

/// Le nom d'un appareil sans Loquet, après celui de son membre.
const PHONE: &str = "telephone";

/// Le nom du lien, si la personne n'en choisit pas.
const DEFAULT_LINK: &str = "relais";

/// Les demandes portées d'un coup à un même relais.
const MAX_TASKS: usize = 8;

/// Les invitations annulées qu'un relais n'a pas encore effacées.
const MAX_CANCELLED: usize = 100;

/// Les dernières invitations finies, pour celui qui attend devant son terminal.
const MAX_OUTCOMES: usize = 16;

/// Présent tant qu'il reste quelque chose à demander à un relais : systemd fait alors tourner
/// `loquet-relay-sync`. Le même chemin que dans `nix/relays.nix`.
const PENDING_FILE: &str = "relay-pending";

/// Ce que Loquet retient d'un relais, avec le lien qui y mène.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Relay {
    /// La clé publique de ce PC sur ce lien.
    own_key: Key,
    /// L'adresse du relais dans la session.
    control: Ipv4Addr,
    /// Ce PC peut inviter quelqu'un que le relais ne connaît pas.
    admin: bool,
    /// Le relais a déjà accepté ce PC.
    registered: bool,
    /// Les PC que ce lien peut joindre, avec leur seule adresse.
    peers: BTreeMap<Key, Ipv4Addr>,
    invitations: BTreeMap<Ticket, Invited>,
    joins: BTreeMap<Ticket, Join>,
    /// Ce que le relais ne sait pas encore : les PC retirés et les invitations annulées.
    separated: BTreeSet<Key>,
    cancelled: BTreeSet<Ticket>,
}

/// Une invitation donnée par ce PC.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Invited {
    secret: Secret,
    member: String,
    group: String,
    /// Le membre n'existe que pour cette invitation.
    created_member: bool,
    /// En secondes depuis 1970.
    expires: u64,
    step: Step,
    /// La clé d'un appareil sans Loquet : personne ne répondra.
    #[serde(default)]
    phone: Option<Key>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
enum Step {
    /// Le relais ne la connaît pas encore.
    Asked,
    /// Quelqu'un peut y répondre. `address` : celle que lui réserve le relais.
    Open { address: Option<Ipv4Addr> },
    /// Le membre a son appareil. Reste à le dire au relais.
    Accepted {
        key: Key,
        device: String,
        reply: Sealed,
    },
}

/// Une invitation reçue, tant que l'invitant n'a pas répondu.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Join {
    secret: Secret,
    /// Absent si l'invitation vient du relais lui-même.
    inviter: Option<Peer>,
    /// L'adresse réservée à ce PC, si le relais ne le connaît pas.
    address: Option<Ipv4Addr>,
    expires: u64,
    member: String,
    /// Le propriétaire a donné ce nom : un membre qui l'a déjà est bien le même.
    #[serde(default)]
    chosen: bool,
    group: String,
    /// Le relais a dit s'il connaît ce PC, dont l'adresse est donc la bonne.
    greeted: bool,
    /// Le relais a l'invitation, et attend l'invitant.
    delivered: bool,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Peer {
    key: Key,
    address: Ipv4Addr,
    name: String,
}

/// Une invitation demandée en ligne de commande.
pub struct Wanted<'a> {
    pub member: &'a str,
    pub group: Option<&'a str>,
    pub relay: Option<&'a str>,
    pub seconds: u32,
    pub phone: Option<Key>,
}

/// Une invitation à accepter.
pub struct Received<'a> {
    pub code: &'a str,
    pub link: Option<&'a str>,
    pub member: Option<&'a str>,
    pub group: Option<&'a str>,
}

impl Relay {
    pub fn control(&self) -> Ipv4Addr {
        self.control
    }

    pub fn peers(&self) -> impl Iterator<Item = (&Key, &Ipv4Addr)> {
        self.peers.iter()
    }

    pub fn is_peer(&self, address: &IpAddr) -> bool {
        self.peers.values().any(|peer| peer == address)
    }

    /// Vrai s'il reste quelque chose à demander au relais.
    pub fn is_pending(&self) -> bool {
        !(self.joins.is_empty()
            && self.invitations.is_empty()
            && self.separated.is_empty()
            && self.cancelled.is_empty())
    }

    /// Ce lien n'a jamais servi, et ne servira plus.
    fn is_useless(&self) -> bool {
        !self.registered && self.peers.is_empty() && self.joins.is_empty()
    }

    /// Une invitation qui ne sert plus. Le relais a pu accepter un téléphone sans que sa
    /// réponse n'arrive.
    fn cancel(&mut self, ticket: Ticket, phone: Option<Key>) {
        self.cancelled.insert(ticket);
        self.separated.extend(phone);
    }

    fn tasks(&self, server: Key, own: Ipv4Addr, name: &str) -> Vec<Ask> {
        // Une seule tant que le relais ne connaît pas ce PC : chacune lui réserve une adresse.
        let current = self.joins.iter().find(|(_, join)| join.delivered);
        let current = current.or_else(|| self.joins.iter().next());
        let current = current.map(|(ticket, _)| ticket);
        let joins = self.joins.iter();
        let joins = joins.filter(|(ticket, _)| self.registered || Some(*ticket) == current);
        let joins = joins.filter_map(|(ticket, join)| {
            if !join.greeted {
                return Some(Ask::Hello);
            }
            let request = match &join.inviter {
                None => None,
                Some(inviter) => {
                    let context = Context {
                        relay: server,
                        inviter: inviter.key,
                        guest: self.own_key,
                    };
                    let joining = Joining {
                        address: own,
                        name: name.to_owned(),
                    };
                    Some(join.secret.seal_joining(&joining, &context)?)
                }
            };
            Some(Ask::Join {
                ticket: *ticket,
                request,
            })
        });
        let cancelled = self.cancelled.iter();
        let cancelled = cancelled.map(|ticket| Ask::Cancel { ticket: *ticket });
        let separated = self.separated.iter().map(|key| Ask::Separate { key: *key });
        let time = unix_time();
        let invitations = self.invitations.iter().filter_map(|(ticket, invited)| {
            let ticket = *ticket;
            match &invited.step {
                Step::Asked => Some(Ask::Invite {
                    ticket,
                    seconds: u32::try_from(invited.expires.checked_sub(time)?).ok()?,
                }),
                Step::Open { .. } => {
                    let key = invited.phone?;
                    Some(Ask::Register { ticket, key })
                }
                Step::Accepted { key, reply, .. } => Some(Ask::Accept {
                    ticket,
                    key: *key,
                    reply: reply.clone(),
                }),
            }
        });
        let mut steps = self.invitations.values();
        let is_open = steps
            .any(|invited| invited.phone.is_none() && matches!(invited.step, Step::Open { .. }));
        joins
            .chain(cancelled)
            .chain(separated)
            .chain(invitations)
            .take(MAX_TASKS)
            .chain(is_open.then_some(Ask::Next))
            .collect()
    }
}

impl Service {
    /// Prépare une invitation. Le membre existe tout de suite, sans appareil ni accès.
    pub fn relay_invite(
        &self,
        state: &mut State,
        wanted: &Wanted,
    ) -> Result<(Ticket, String), Refusal> {
        if state.locked {
            return Err(Refusal::Lockdown);
        }
        let link = pick_relay(&state.store, wanted.relay)?;
        let group = wanted.group.map_or_else(|| short(&link), str::to_owned);
        let created_member = self.add_to_group(state, &group, &link, wanted.member)?;
        let secret = random_secret()?;
        let ticket = secret.ticket();
        let relay = relay_mut(&mut state.store, &link)?;
        if wanted
            .phone
            .is_some_and(|key| key == relay.own_key || relay.peers.contains_key(&key))
        {
            return Err(Refusal::InvalidName(PHONE.to_owned()));
        }
        let invited = Invited {
            secret,
            member: wanted.member.to_owned(),
            group: group.clone(),
            created_member,
            expires: unix_time() + u64::from(wanted.seconds),
            step: Step::Asked,
            phone: wanted.phone,
        };
        relay_mut(&mut state.store, &link)?
            .invitations
            .insert(ticket, invited);
        Ok((ticket, group))
    }

    /// Annule les invitations données à ce membre, ou reçues de lui. Ou une seule.
    pub fn relay_cancel(
        &self,
        state: &mut State,
        member: &str,
        only: Option<Ticket>,
    ) -> Result<(), Refusal> {
        let mut found = false;
        let mut cancelled = Vec::new();
        for (_, relay) in state.store.relays_mut() {
            let invitations = &mut relay.invitations;
            let given = invitations.extract_if(.., |ticket, invited| {
                invited.member == member
                    && only.is_none_or(|only| only == *ticket)
                    && !matches!(invited.step, Step::Accepted { .. })
            });
            let given: Vec<_> = given.collect();
            for (ticket, invited) in given {
                relay.cancel(ticket, invited.phone);
                cancelled.push(invited);
            }
            let joins = relay.joins.len();
            relay.joins.retain(|ticket, join| match only {
                Some(only) => only != *ticket,
                None => join.member != member,
            });
            found |= relay.joins.len() < joins;
        }
        if !found && cancelled.is_empty() {
            return Err(Refusal::NoInvitation(member.to_owned()));
        }
        for invited in &cancelled {
            state.store.forget_empty_member(invited);
        }
        forget_useless(&mut state.store);
        Ok(())
    }

    /// Accepte une invitation, et dit dans quel groupe entrera l'invitant, s'il y en a un. Si
    /// ce PC est déjà sur ce relais, il garde sa clé et son lien.
    pub fn relay_join(
        &self,
        state: &mut State,
        received: &Received,
    ) -> Result<(Ticket, Option<String>), Refusal> {
        if state.locked {
            return Err(Refusal::Lockdown);
        }
        let invitation =
            Invitation::parse(received.code).map_err(|_| Refusal::UnreadableInvitation)?;
        if invitation.expires <= unix_time() {
            return Err(Refusal::ExpiredInvitation);
        }
        let mut relays = state.store.relays();
        let known = relays.find(|(_, link, _)| server_key(link) == Some(invitation.relay));
        let known = known.map(|(name, _, relay)| (name.clone(), relay.own_key));
        drop(relays);
        let link = match known {
            Some((_, own_key)) if invitation.inviter.as_ref().map(|i| i.key) == Some(own_key) => {
                return Err(Refusal::OwnInvitation);
            }
            Some((name, _)) => name,
            None => self.create_link(&mut state.store, received.link, &invitation)?,
        };

        let group = received.group.map_or_else(|| short(&link), str::to_owned);
        let mut member = String::new();
        if let Some(inviter) = &invitation.inviter {
            // L'adresse vient de l'invitant : elle ne doit rien prendre ici.
            let network = Network::read(&self.config, &state.store);
            let address = IpAddr::from(inviter.address);
            if let Some(kind) = network.forbids_received(Some(&link), &address) {
                return Err(Refusal::AddressConflict(address, kind));
            }
            member = match received.member {
                Some(member) => member.to_owned(),
                None => {
                    // Le nom vient de l'autre PC. Il commence par celui du lien, pour ne
                    // prendre celui de rien d'autre.
                    let name = format!("{}-{}", short(&link), safe_name(&inviter.name));
                    self.free_member(&state.store, &name)?
                }
            };
            // Un nom refusé l'est tout de suite, tant que quelqu'un peut en choisir un autre.
            let mut attempt = state.clone();
            self.add_to_group(&mut attempt, &group, &link, &member)?;
        }
        let ticket = invitation.secret.ticket();
        let join = Join {
            secret: invitation.secret,
            inviter: invitation.inviter.map(|inviter| Peer {
                key: inviter.key,
                address: inviter.address,
                name: safe_name(&inviter.name),
            }),
            address: invitation.address,
            expires: invitation.expires,
            member,
            chosen: received.member.is_some(),
            group,
            greeted: false,
            delivered: false,
        };
        let relay = relay_mut(&mut state.store, &link)?;
        // Il a pu être retiré avant : cette invitation l'emporte.
        if let Some(inviter) = &join.inviter {
            relay.separated.remove(&inviter.key);
        }
        let group = join.inviter.is_some().then(|| join.group.clone());
        relay.joins.insert(ticket, join);
        Ok((ticket, group))
    }

    /// Ce nom, ou le même avec un numéro si un membre l'a déjà, ou l'aura bientôt.
    fn free_member(&self, store: &Store, name: &str) -> Result<String, Refusal> {
        let groups = self.groups(store);
        let members = groups.iter().flat_map(|group| &group.members);
        let mut taken: BTreeSet<&String> = members.map(|member| &member.name).collect();
        for (_, _, relay) in store.relays() {
            taken.extend(relay.joins.values().map(|join| &join.member));
        }
        let free = numbered(name).find(|name| !taken.contains(name));
        free.ok_or_else(|| Refusal::InvalidName(name.to_owned()))
    }

    /// Le nom du nouveau lien. Sa clé privée est créée ici, et chiffrée pour cette machine.
    fn create_link(
        &self,
        store: &mut Store,
        name: Option<&str>,
        invitation: &Invitation,
    ) -> Result<String, Refusal> {
        let Some(address) = invitation.address else {
            return Err(Refusal::OnlyKnownPcs);
        };
        let network = Network::read(&self.config, store);
        for address in [address, invitation.control] {
            if let Some(kind) = network.forbids_received(None, &address.into()) {
                return Err(Refusal::AddressConflict(address.into(), kind));
            }
        }
        let link = match name {
            Some(name) => {
                link_name(name).ok_or_else(|| Refusal::InvalidLinkName(name.to_owned()))?
            }
            None => {
                let names = (1..).map(|number| match number {
                    1 => format!("{LINK_PREFIX}{DEFAULT_LINK}"),
                    _ => format!("{LINK_PREFIX}{DEFAULT_LINK}{number}"),
                });
                let mut free = names.filter(|name| !store.links().contains_key(name));
                free.next().expect("names never run out")
            }
        };
        if store.links().contains_key(&link) {
            return Err(Refusal::LinkExists(link));
        }

        let failed = |error: io::Error| Refusal::SaveFailed(error.to_string());
        let private_key = wg("genkey", "").map_err(failed)?;
        let own_key = wg("pubkey", &private_key).map_err(failed)?;
        let unusable = || Refusal::SaveFailed("wg: unexpected key".to_owned());
        let own_key = Key::try_from(own_key).map_err(|_| unusable())?;
        let config = WireguardConfig {
            private_key: SecretKey::try_from(private_key).map_err(|_| unusable())?,
            addresses: vec![address.into()],
            mtu: None,
            server_key: wireguard::Key::try_from(invitation.relay.to_string())
                .map_err(|_| Refusal::UnreadableInvitation)?,
            preshared_key: None,
            endpoint: Endpoint::try_from(invitation.endpoint.clone())
                .map_err(|_| Refusal::UnreadableInvitation)?,
            dns: Vec::new(),
            carries: Default::default(),
        };
        imports::save_secrets(&self.store_file, &link, &config).map_err(failed)?;
        let relay = Relay {
            own_key,
            control: invitation.control,
            admin: false,
            registered: false,
            peers: BTreeMap::new(),
            invitations: BTreeMap::new(),
            joins: BTreeMap::new(),
            separated: BTreeSet::new(),
            cancelled: BTreeSet::new(),
        };
        let imported = Imported::from(&config).with_relay(relay);
        store.add_link(link.clone(), imported, self.config.only_link(store));
        Ok(link)
    }

    /// Met ce membre dans ce groupe, sur ce lien, et crée au besoin l'un et l'autre. Vrai si
    /// le membre vient d'être créé.
    fn add_to_group(
        &self,
        state: &mut State,
        group: &str,
        link: &str,
        member: &str,
    ) -> Result<bool, Refusal> {
        let groups = self.groups(&state.store);
        let is_known = groups
            .iter()
            .flat_map(|group| &group.members)
            .any(|known| known.name == member);
        let known = groups
            .iter()
            .find(|known| known.name == group && !known.permanent);
        match known {
            Some(known) if known.link.as_deref() != Some(link) => {
                return Err(Refusal::OtherLink(group.to_owned()));
            }
            Some(known) if known.members.iter().any(|known| known.name == member) => {
                return Ok(false);
            }
            Some(_) => {}
            None => {
                let group = group.to_owned();
                let link = link.to_owned();
                let add = Change::GroupAdd {
                    group: group.clone(),
                };
                self.change(state, &add)?;
                self.change(state, &Change::GroupLink { group, link })?;
            }
        }
        let change = Change::MemberAdd {
            group: group.to_owned(),
            member: member.to_owned(),
        };
        self.change(state, &change)?;
        Ok(!is_known)
    }

    /// Ce qu'il y a à porter aux relais, s'il y a quelque chose.
    pub fn relay_work(&self) -> Vec<RelayTask> {
        let store = &self.state().store;
        let network = Network::read(&self.config, store);
        let name = own_name();
        let relays = store.relays().filter_map(|(link, imported, relay)| {
            let own = own_address(imported)?;
            // Son adresse est celle d'une autre machine sur ce réseau.
            if network.forbids_relay(link).is_some() {
                return None;
            }
            let asks = relay.tasks(server_key(imported)?, own, &name);
            Some(asks.into_iter().map(move |ask| RelayTask {
                link: link.clone(),
                from: own,
                to: SocketAddrV4::new(relay.control, PORT),
                ask,
            }))
        });
        relays.flatten().collect()
    }

    /// Vrai si une invitation a expiré, et que tout doit être remis d'accord.
    pub fn has_expired_invitation(&self) -> bool {
        let mut store = self.state().store.clone();
        expire(&mut store, unix_time())
    }

    /// Prend en compte la réponse d'un relais. Faux si elle ne change rien.
    pub fn relay_answer(
        &self,
        state: &mut State,
        link: &str,
        ask: &Ask,
        answer: &Answer,
    ) -> Result<bool, Refusal> {
        let before = (state.store.clone(), state.outcomes.len());
        let network = Network::read(&self.config, &state.store);
        let relay = relay_mut(&mut state.store, link)?;
        match (ask, answer) {
            (Ask::Hello, Answer::Hello(known)) => {
                self.greeted(state, link, known.is_some(), &network)?;
                // Le relais dit aux autres celle qu'il lui a donnée : ce PC doit s'y tenir.
                let own = state.store.links().get(link).and_then(own_address);
                if let Some(address) = known.and_then(|known| known.address)
                    && Some(address) != own
                    && relay_mut(&mut state.store, link)?.peers.is_empty()
                    && is_neighbor(relay_mut(&mut state.store, link)?.control, address)
                    && network
                        .forbids_received(Some(link), &address.into())
                        .is_none()
                {
                    state.store.move_link(link, address.into());
                }
                if let Some(known) = known {
                    let relay = relay_mut(&mut state.store, link)?;
                    (relay.registered, relay.admin) = (true, known.admin);
                }
            }
            (Ask::Join { ticket, .. }, Answer::Waiting) => {
                if let Some(join) = relay.joins.get_mut(ticket) {
                    join.delivered = true;
                }
            }
            (Ask::Join { ticket, .. }, Answer::Joined { registered, reply }) => {
                let Some(join) = relay.joins.get(ticket).cloned() else {
                    return Ok(false);
                };
                (relay.registered, relay.admin) = (true, registered.admin);
                self.joined(state, link, *ticket, &join, reply.as_ref())?;
            }
            (Ask::Join { ticket, .. }, Answer::Refused(refusal)) => {
                if relay.joins.remove(ticket).is_some() {
                    let failure = RelayFailure::Refused(*refusal);
                    state.remember(*ticket, Progress::Failed(failure));
                }
            }
            (Ask::Invite { ticket, .. }, Answer::Invited { address }) => {
                relay.admin = address.is_some();
                let own = state.store.links().get(link).and_then(own_address);
                let relay = relay_mut(&mut state.store, link)?;
                let is_safe = address.is_none_or(|address| {
                    is_neighbor(relay.control, address)
                        && Some(address) != own
                        && !relay.is_peer(&address.into())
                        && network
                            .forbids_received(Some(link), &address.into())
                            .is_none()
                });
                if let Some(invited) = relay.invitations.get_mut(ticket)
                    && invited.step == Step::Asked
                {
                    if invited.phone.is_some() && address.is_none() {
                        // Ce PC n'administre pas le relais.
                        let refusal = loquet_control::Refusal::NotAllowed;
                        self.fail(state, link, ticket, RelayFailure::Refused(refusal))?;
                    } else if is_safe {
                        invited.step = Step::Open { address: *address };
                    } else {
                        self.fail(state, link, ticket, RelayFailure::UnsafeAddress)?;
                    }
                }
            }
            (Ask::Invite { ticket, .. }, Answer::Refused(refusal)) => {
                self.fail(state, link, ticket, RelayFailure::Refused(*refusal))?;
            }
            (Ask::Register { ticket, .. }, Answer::Done) => {
                self.phone_registered(state, link, ticket)?;
            }
            (Ask::Register { ticket, .. }, Answer::Refused(refusal)) => {
                self.fail(state, link, ticket, RelayFailure::Refused(*refusal))?;
            }
            (Ask::Next, Answer::Next(Some(arrival))) => {
                self.arrived(state, link, arrival)?;
            }
            (Ask::Accept { ticket, .. }, Answer::Done) => {
                relay.invitations.remove(ticket);
            }
            // Expirée juste avant : la paire n'existe pas, l'appareil ne mène à rien.
            (Ask::Accept { ticket, key, .. }, Answer::Refused(refusal)) => {
                let address = relay.peers.get(key).copied();
                if let Some(Invited {
                    member,
                    step: Step::Accepted { device, .. },
                    ..
                }) = relay.invitations.get(ticket)
                    && let Some(address) = address
                {
                    let change = Change::DeviceRemove {
                        member: member.clone(),
                        device: device.clone(),
                        addresses: vec![address.into()],
                    };
                    // Il a pu être retiré entre-temps.
                    _ = self.change(state, &change);
                }
                self.fail(state, link, ticket, RelayFailure::Refused(*refusal))?;
            }
            (Ask::Separate { key }, Answer::Done) => _ = relay.separated.remove(key),
            (Ask::Cancel { ticket }, Answer::Done) => _ = relay.cancelled.remove(ticket),
            // Rien de nouveau, ou une réponse à côté de la question.
            _ => {}
        }
        forget_useless(&mut state.store);
        Ok(before != (state.store.clone(), state.outcomes.len()))
    }

    /// L'adresse de ce PC est celle que connaît le relais, ou celle qu'il lui réserve.
    fn greeted(
        &self,
        state: &mut State,
        link: &str,
        is_known: bool,
        network: &Network,
    ) -> Result<(), Refusal> {
        let own = state.store.links().get(link).and_then(own_address);
        let relay = relay_mut(&mut state.store, link)?;
        let mut address = own;
        let mut failed = Vec::new();
        for (ticket, join) in &mut relay.joins {
            if join.greeted {
                continue;
            }
            join.greeted = true;
            if is_known || join.address == address {
                continue;
            }
            // Le relais a oublié ce PC, et a pu donner son adresse à un autre.
            match join.address {
                None => failed.push((
                    *ticket,
                    RelayFailure::Refused(loquet_control::Refusal::NotAllowed),
                )),
                Some(new) if network.forbids_received(Some(link), &new.into()).is_some() => {
                    failed.push((*ticket, RelayFailure::UnsafeAddress));
                }
                Some(new) => address = Some(new),
            }
        }
        for (ticket, failure) in failed {
            relay_mut(&mut state.store, link)?.joins.remove(&ticket);
            state.remember(ticket, Progress::Failed(failure));
        }
        if let Some(address) = address
            && Some(address) != own
        {
            state.store.move_link(link, address.into());
        }
        Ok(())
    }

    /// L'invitant a répondu, ou le relais accepte son premier PC.
    fn joined(
        &self,
        state: &mut State,
        link: &str,
        ticket: Ticket,
        join: &Join,
        reply: Option<&Sealed>,
    ) -> Result<(), Refusal> {
        let server = state.store.links().get(link).and_then(server_key);
        let relay = relay_mut(&mut state.store, link)?;
        let registered_admin = relay.admin;
        let mut progress = Progress::Joined {
            link: link.to_owned(),
            member: None,
            admin: registered_admin,
        };
        if let Some(inviter) = &join.inviter {
            let context = Context {
                relay: server.ok_or_else(|| Refusal::UnknownLink(link.to_owned()))?,
                inviter: inviter.key,
                guest: relay.own_key,
            };
            // Seul l'invitant a pu l'écrire, pour la clé de ce PC.
            let acceptance = reply.and_then(|reply| join.secret.open_acceptance(reply, &context));
            if acceptance.is_none_or(|acceptance| acceptance.address != inviter.address) {
                relay.joins.remove(&ticket);
                relay.separated.insert(inviter.key);
                state.remember(ticket, Progress::Failed(RelayFailure::Tampered));
                return Ok(());
            }
            // Les deux PC se connaissent déjà, peut-être sous un autre nom.
            let is_known = relay.peers.get(&inviter.key) == Some(&inviter.address);
            let has_it = |known: &IpAddr| *known == inviter.address;
            if is_known && let Some(member) = state.store.members_with(has_it).pop() {
                relay_mut(&mut state.store, link)?.joins.remove(&ticket);
                let progress = Progress::Joined {
                    link: link.to_owned(),
                    member: Some(member),
                    admin: registered_admin,
                };
                state.remember(ticket, progress);
                return Ok(());
            }
            // Seul un nom donné par le propriétaire désigne un membre déjà là.
            let others = self.groups(&state.store);
            let is_taken = |name: &String| {
                let mut members = others.iter().flat_map(|group| &group.members);
                members.any(|member| member.name == *name)
            };
            let mut names = numbered(&join.member)
                .filter(|name| join.chosen && *name == join.member || !is_taken(name));
            let added = names.find_map(|member| {
                let mut attempt = state.clone();
                match self.add_to_group(&mut attempt, &join.group, link, &member) {
                    Err(Refusal::NameUnavailable(..)) => None,
                    Err(refusal) => Some(Err(refusal)),
                    Ok(_) => Some(Ok((attempt, member))),
                }
            });
            let added = added.unwrap_or_else(|| Err(Refusal::InvalidName(join.member.clone())));
            let added = added.and_then(|(mut attempt, member)| {
                let device = self.add_peer(&mut attempt, link, &member, inviter)?;
                Ok(device.map(|_| (attempt, member)))
            });
            let (attempt, member) = match added {
                Ok(Some(added)) => added,
                Ok(None) => return Ok(()),
                Err(refusal) => {
                    eprintln!("{link}: cannot add the inviter: {refusal:?}");
                    let relay = relay_mut(&mut state.store, link)?;
                    relay.joins.remove(&ticket);
                    relay.separated.insert(inviter.key);
                    state.remember(ticket, Progress::Failed(RelayFailure::CannotAdd));
                    return Ok(());
                }
            };
            *state = attempt;
            progress = Progress::Joined {
                link: link.to_owned(),
                member: Some(member),
                admin: registered_admin,
            };
        }
        relay_mut(&mut state.store, link)?.joins.remove(&ticket);
        state.remember(ticket, progress);
        Ok(())
    }

    /// Quelqu'un répond à une invitation de ce PC. Le relais ne fait que le dire : seul ce
    /// qui est scellé par le secret est cru.
    fn arrived(&self, state: &mut State, link: &str, arrival: &Arrival) -> Result<(), Refusal> {
        let server = state.store.links().get(link).and_then(server_key);
        let own = state.store.links().get(link).and_then(own_address);
        let relay = relay_mut(&mut state.store, link)?;
        let ticket = arrival.ticket;
        let invited = relay.invitations.get(&ticket).cloned();
        if let Some(Step::Accepted { .. }) = invited.as_ref().map(|invited| &invited.step) {
            // Le relais ne sait pas encore qu'il est accepté.
            return Ok(());
        }
        let invited = invited.filter(|invited| {
            invited.expires > unix_time()
                && invited.phone.is_none()
                && matches!(invited.step, Step::Open { .. })
        });
        // Inconnue : rien à retenir, un relais peut en inventer sans fin. Celles que ce PC a
        // annulées ou laissées expirer lui sont déjà signalées.
        let (Some(invited), Some(server)) = (invited, server) else {
            return Ok(());
        };
        let context = Context {
            relay: server,
            inviter: relay.own_key,
            guest: arrival.key,
        };
        let is_other = arrival.key != relay.own_key && arrival.key != server;
        let joining = invited.secret.open_joining(&arrival.request, &context);
        let Some(joining) = joining.filter(|_| is_other) else {
            return self.fail(state, link, &ticket, RelayFailure::Tampered);
        };

        // Un PC que le relais ne connaît pas prend l'adresse qu'il lui a réservée. Un autre garde
        // la sienne, que le relais dit aussi : l'un des deux ne suffit pas pour en changer.
        let Step::Open { address: reserved } = invited.step else {
            return Ok(());
        };
        if !is_expected(joining.address, reserved, arrival.registered) {
            return self.fail(state, link, &ticket, RelayFailure::UnsafeAddress);
        }

        let acceptance = Acceptance {
            address: own.ok_or_else(|| Refusal::UnknownLink(link.to_owned()))?,
        };
        let reply = invited.secret.seal_acceptance(&acceptance, &context);
        let reply = reply.ok_or_else(|| Refusal::SaveFailed("cannot seal".to_owned()))?;
        let peer = Peer {
            key: arrival.key,
            address: joining.address,
            name: safe_name(&joining.name),
        };
        let mut attempt = state.clone();
        let device = match self.add_peer(&mut attempt, link, &invited.member, &peer) {
            Ok(Some(device)) => device,
            Ok(None) => return Ok(()),
            Err(refusal) => {
                eprintln!("{link}: cannot add the device: {refusal:?}");
                return self.fail(state, link, &ticket, RelayFailure::UnsafeAddress);
            }
        };
        *state = attempt;
        let relay = relay_mut(&mut state.store, link)?;
        if let Some(invited) = relay.invitations.get_mut(&ticket) {
            invited.step = Step::Accepted {
                key: arrival.key,
                device,
                reply,
            };
        }
        Ok(())
    }

    /// Le relais accepte la clé que ce PC lui a donnée : son membre reçoit l'appareil.
    fn phone_registered(
        &self,
        state: &mut State,
        link: &str,
        ticket: &Ticket,
    ) -> Result<(), Refusal> {
        let imported = state.store.links().get(link);
        let server = imported.and_then(server_key);
        let own = imported.and_then(own_address);
        let endpoint = imported.map(Imported::endpoint);
        let relay = relay_mut(&mut state.store, link)?;
        let (control, own_key) = (relay.control, relay.own_key);
        let invited = relay.invitations.get(ticket).cloned();
        let Some(Invited {
            member,
            phone: Some(key),
            step: Step::Open {
                address: Some(address),
            },
            ..
        }) = invited
        else {
            return Ok(());
        };
        let (Some(server), Some(own), Some(endpoint)) = (server, own, endpoint) else {
            return self.fail(state, link, ticket, RelayFailure::CannotAdd);
        };
        let peer = Peer {
            key,
            address,
            name: PHONE.to_owned(),
        };
        let mut attempt = state.clone();
        let device = match self.add_peer(&mut attempt, link, &member, &peer) {
            Ok(Some(device)) => device,
            // Quelqu'un attend devant son écran : il peut fermer cet accès, puis recommencer.
            Ok(None) => return self.fail(state, link, ticket, RelayFailure::SensitiveOpen),
            Err(refusal) => {
                eprintln!("{link}: cannot add the phone: {refusal:?}");
                return self.fail(state, link, ticket, RelayFailure::CannotAdd);
            }
        };
        *state = attempt;
        relay_mut(&mut state.store, link)?
            .invitations
            .remove(ticket);
        let phone = PhoneLink {
            device,
            address,
            relay: server,
            endpoint,
            control,
            pc: own_key,
            pc_address: own,
            page: self.config.member_page,
        };
        state.remember(*ticket, Progress::Phone(phone));
        Ok(())
    }

    /// Donne à ce membre l'appareil qui a cette clé, et dit sous quel nom. Rien s'il faut
    /// attendre : personne n'est là pour approuver un accès sensible, et le groupe en ouvre
    /// un en ce moment.
    fn add_peer(
        &self,
        state: &mut State,
        link: &str,
        member: &str,
        peer: &Peer,
    ) -> Result<Option<String>, Refusal> {
        let address = IpAddr::from(peer.address);
        let own = state.store.links().get(link).and_then(own_address);
        let network = Network::read(&self.config, &state.store);
        if let Some(kind) = network.forbids_received(Some(link), &address) {
            return Err(Refusal::AddressConflict(address, kind));
        }
        let groups = self.groups(&state.store);
        let relay = relay_mut(&mut state.store, link)?;
        // Il prendrait sinon les autorisations ou le trafic d'un autre appareil : son adresse
        // vient de lui, et rien n'empêche un ami de donner celle d'un autre.
        let known = relay.peers.get(&peer.key).copied();
        let mut members = groups.iter().flat_map(|group| &group.members);
        let is_taken = members.any(|other| {
            let mut devices = other.devices.iter();
            let has_it = devices.any(|device| device.addresses.contains(&address));
            has_it && !(known == Some(peer.address) && other.name == member)
        });
        if is_taken
            || known.is_some_and(|known| known != peer.address)
            || !is_neighbor(relay.control, peer.address)
            || Some(peer.address) == own
        {
            return Err(Refusal::AddressConflict(address, ConflictKind::OwnAddress));
        }
        relay.separated.remove(&peer.key);
        relay.peers.insert(peer.key, peer.address);

        let members = groups.iter().flat_map(|group| &group.members);
        let devices: Vec<_> = members
            .filter(|known| known.name == member)
            .flat_map(|known| &known.devices)
            .collect();
        let mut known = devices.iter();
        if let Some(known) = known.find(|device| device.addresses.contains(&address)) {
            return Ok(Some(known.name.clone()));
        }
        let before = state.clone();
        for device in numbered(&device_name(member, &peer.name)) {
            // Une autre machine du même nom : ses adresses seraient ajoutées à celle-là.
            if devices.iter().any(|known| known.name == device) {
                continue;
            }
            let change = Change::DeviceAdd {
                member: member.to_owned(),
                device: device.clone(),
                addresses: vec![address],
            };
            let mut attempt = before.clone();
            match self.change(&mut attempt, &change) {
                Err(Refusal::NameUnavailable(..)) => continue,
                Err(refusal) => return Err(refusal),
                Ok(_) => {}
            }
            let (before, after) = (self.snapshot(&before), self.snapshot(&attempt));
            let needed = Approval::needed(&Request::Change(change), &before, &after, now());
            if !needed.is_ok_and(|needed| Approval::default().covers(&needed)) {
                eprintln!("{link}: a new device waits until sensitive access is closed");
                return Ok(None);
            }
            *state = attempt;
            return Ok(Some(device));
        }
        Err(Refusal::InvalidName(peer.name.clone()))
    }

    /// Une invitation donnée qui ne mènera à rien.
    fn fail(
        &self,
        state: &mut State,
        link: &str,
        ticket: &Ticket,
        failure: RelayFailure,
    ) -> Result<(), Refusal> {
        let relay = relay_mut(&mut state.store, link)?;
        let invited = relay.invitations.remove(ticket);
        relay.cancel(*ticket, invited.as_ref().and_then(|invited| invited.phone));
        if let Some(invited) = invited {
            // Le propriétaire ne regarde plus forcément.
            eprintln!("{link}: invitation of {:?}: {failure:?}", invited.member);
            state.store.forget_empty_member(&invited);
            state.remember(*ticket, Progress::Failed(failure));
        }
        Ok(())
    }

    /// Où en est cette invitation, donnée ou reçue. Le code n'est donné qu'à celui qui l'a
    /// demandée : son numéro ne se devine pas.
    pub fn relay_progress(&self, ticket: &Ticket) -> Progress {
        let state = self.state();
        if let Some((_, progress)) = state.outcomes.iter().find(|(known, _)| known == ticket) {
            return progress.clone();
        }
        for (_, link, relay) in state.store.relays() {
            if let Some(join) = relay.joins.get(ticket) {
                return match join.delivered {
                    true => Progress::Waiting,
                    false => Progress::Contacting,
                };
            }
            let Some(invited) = relay.invitations.get(ticket) else {
                continue;
            };
            let (Step::Open { address }, None, Some(own), Some(server)) = (
                &invited.step,
                invited.phone,
                own_address(link),
                server_key(link),
            ) else {
                return Progress::Contacting;
            };
            let invitation = Invitation {
                relay: server,
                endpoint: link.endpoint(),
                control: relay.control,
                address: *address,
                expires: invited.expires,
                secret: invited.secret.clone(),
                inviter: Some(Inviter {
                    key: relay.own_key,
                    address: own,
                    name: own_name(),
                }),
            };
            return Progress::Ready {
                code: invitation.code(),
                only_known: address.is_none(),
            };
        }
        Progress::Failed(RelayFailure::Refused(
            loquet_control::Refusal::UnknownInvitation,
        ))
    }

    /// Les relais, avec leurs membres et leurs invitations. Jamais un code ni un secret.
    pub fn relay_list(&self) -> Vec<RelayInfo> {
        let store = &self.state().store;
        let groups = self.groups(store);
        let time = unix_time();
        let relays = store.relays().map(|(name, link, relay)| {
            let mut members = Vec::new();
            for member in groups.iter().flat_map(|group| &group.members) {
                for device in &member.devices {
                    let known = (member.name.clone(), device.name.clone());
                    let mut addresses = device.addresses.iter();
                    if addresses.any(|address| relay.is_peer(address)) && !members.contains(&known)
                    {
                        members.push(known);
                    }
                }
            }
            let guest = |member: &String, expires: u64| RelayGuest {
                member: member.clone(),
                seconds_left: expires.saturating_sub(time),
            };
            let invitations = relay.invitations.values();
            let joins = relay.joins.values();
            RelayInfo {
                link: name.clone(),
                address: own_address(link).map(IpAddr::from),
                endpoint: link.endpoint(),
                admin: relay.admin,
                members,
                invited: invitations.map(|i| guest(&i.member, i.expires)).collect(),
                joining: joins.map(|j| guest(&j.member, j.expires)).collect(),
                to_separate: relay.separated.len(),
            }
        });
        relays.collect()
    }
}

impl State {
    fn remember(&mut self, ticket: Ticket, progress: Progress) {
        self.outcomes.push((ticket, progress));
        let extra = self.outcomes.len().saturating_sub(MAX_OUTCOMES);
        self.outcomes.drain(..extra);
    }
}

impl Store {
    pub fn relays(&self) -> impl Iterator<Item = (&String, &Imported, &Relay)> {
        let links = self.links().iter();
        links.filter_map(|(name, link)| Some((name, link, link.relay()?)))
    }

    /// Les membres que ce lien ne joint que par son relais.
    pub fn members_on_relay(&self, link: &str) -> Vec<String> {
        let relay = self.links().get(link).and_then(Imported::relay);
        let relay = relay.into_iter();
        let mut members: Vec<String> = relay
            .flat_map(|relay| self.members_with(|address| relay.is_peer(address)))
            .collect();
        members.dedup();
        members
    }

    /// Le nombre de PC que le relais de ce lien doit encore séparer de celui-ci. Un téléphone
    /// qu'il a peut-être déjà accepté compte : le relais ne l'oublierait pas seul.
    pub fn to_separate(&self, link: &str) -> usize {
        let relay = self.links().get(link).and_then(Imported::relay);
        relay.map_or(0, |relay| {
            let invitations = relay.invitations.values();
            let phones = invitations.filter(|invited| invited.phone.is_some());
            relay.separated.len() + phones.count()
        })
    }

    /// Vrai si le membre n'a cette adresse que par un relais.
    pub fn is_on_relay(&self, address: &IpAddr) -> bool {
        self.relays().any(|(_, _, relay)| relay.is_peer(address))
    }

    /// Un membre créé pour une invitation qui n'a servi à personne.
    fn forget_empty_member(&mut self, invited: &Invited) {
        if invited.created_member {
            self.forget_member_without_device(&invited.group, &invited.member);
        }
    }
}

/// Après chaque changement : un PC qui n'est plus l'appareil de personne n'a plus rien à
/// faire sur le relais, ni une invitation pour un membre parti.
pub fn reconcile(store: &mut Store) {
    expire(store, unix_time());
    let addresses = store.device_addresses();
    let members = store.member_names();
    for (_, relay) in store.relays_mut() {
        let gone = relay.peers.extract_if(.., |_, address| {
            !addresses.contains(&IpAddr::from(*address))
        });
        relay.separated.extend(gone.map(|(key, _)| key));
        // Retiré avant que le relais ne sache qu'il est accepté : le lui dire ferait revenir la
        // paire.
        let peers = &relay.peers;
        let refused = relay.invitations.extract_if(.., |_, invited| {
            matches!(&invited.step, Step::Accepted { key, .. } if !peers.contains_key(key))
        });
        relay.cancelled.extend(refused.map(|(ticket, _)| ticket));
        let left = relay.invitations.extract_if(.., |_, invited| {
            !members.contains(&(invited.group.clone(), invited.member.clone()))
        });
        let left: Vec<_> = left.collect();
        for (ticket, invited) in left {
            relay.cancel(ticket, invited.phone);
        }
        // Un relais qui ne répond plus à cela les oubliera à leur fin.
        while relay.cancelled.len() > MAX_CANCELLED {
            relay.cancelled.pop_first();
        }
    }
}

/// Vrai si une invitation est arrivée à son terme.
fn expire(store: &mut Store, time: u64) -> bool {
    let mut expired = Vec::new();
    let mut found = false;
    for (_, relay) in store.relays_mut() {
        let invitations = relay.invitations.extract_if(.., |_, invited| {
            // Déjà acceptée, le relais doit encore l'apprendre.
            invited.expires <= time && !matches!(invited.step, Step::Accepted { .. })
        });
        let invitations: Vec<_> = invitations.collect();
        for (ticket, invited) in invitations {
            relay.cancel(ticket, invited.phone);
            expired.push(invited);
        }
        let joins = relay.joins.len();
        relay
            .joins
            .retain(|_, join| join.expires + u64::from(REPLY_LIFETIME) > time);
        found |= relay.joins.len() < joins;
    }
    for invited in &expired {
        store.forget_empty_member(invited);
    }
    if found {
        forget_useless(store);
    }
    found || !expired.is_empty()
}

/// Un lien créé pour une invitation qui a échoué.
fn forget_useless(store: &mut Store) {
    let relays = store.relays().filter(|(_, _, relay)| relay.is_useless());
    let useless: Vec<String> = relays.map(|(name, _, _)| name.clone()).collect();
    for link in useless {
        store.remove_link(&link);
    }
}

/// Une fois l'état sur le disque, où un lien lit ce qu'il lui faut : démarre ceux qui ont
/// quelque chose à demander, même si rien n'y est ouvert, et le service qui parle aux relais.
pub fn follow(store: &Store, store_file: &Path) -> io::Result<()> {
    let relays = store.relays().filter(|(_, _, relay)| relay.is_pending());
    let pending: Vec<&str> = relays.map(|(name, _, _)| name.as_str()).collect();
    let pending_file = store_file.with_file_name(PENDING_FILE);
    if !pending.is_empty() {
        imports::start(&pending)?;
        return fs::write(pending_file, "");
    }
    match fs::remove_file(pending_file) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Le relais choisi, ou le seul.
fn pick_relay(store: &Store, wanted: Option<&str>) -> Result<String, Refusal> {
    let mut relays = store.relays().map(|(name, _, _)| name.clone());
    if let Some(wanted) = wanted {
        let link = link_name(wanted);
        let found = relays.find(|name| Some(name) == link.as_ref());
        return found.ok_or_else(|| Refusal::NotRelay(wanted.to_owned()));
    }
    match (relays.next(), relays.next()) {
        (Some(only), None) => Ok(only),
        (None, _) => Err(Refusal::NoRelay),
        (Some(_), Some(_)) => Err(Refusal::SeveralRelays),
    }
}

fn relay_mut<'a>(store: &'a mut Store, link: &str) -> Result<&'a mut Relay, Refusal> {
    let mut relays = store.relays_mut();
    let relay = relays.find(|(name, _)| *name == link);
    relay
        .map(|(_, relay)| relay)
        .ok_or_else(|| Refusal::NotRelay(link.to_owned()))
}

fn server_key(link: &Imported) -> Option<Key> {
    Key::try_from(link.server_key().to_string()).ok()
}

/// Un lien par relais n'a qu'une adresse.
fn own_address(link: &Imported) -> Option<Ipv4Addr> {
    link.addresses().iter().find_map(|address| match address {
        IpAddr::V4(address) => Some(*address),
        IpAddr::V6(_) => None,
    })
}

/// Le nom du groupe des membres joints par ce lien, s'il n'est pas choisi.
fn short(link: &str) -> String {
    link.strip_prefix(LINK_PREFIX).unwrap_or(link).to_owned()
}

fn own_name() -> String {
    let name = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    safe_name(name.split('.').next().unwrap_or_default())
}

/// Vrai si l'adresse que donne un invité est celle que le relais a pour lui.
fn is_expected(given: Ipv4Addr, reserved: Option<Ipv4Addr>, registered: Option<Ipv4Addr>) -> bool {
    Some(given) == registered.or(reserved)
}

/// Un nom venu d'un autre PC : seulement de quoi faire un nom simple.
fn safe_name(name: &str) -> String {
    let kept = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-');
    let kept: String = kept.take(40).collect();
    let kept = kept.trim_matches('-');
    let has_letter = kept.contains(|c: char| c.is_ascii_alphabetic());
    if has_letter && is_valid_name(kept) {
        kept.to_owned()
    } else {
        "pc".to_owned()
    }
}

/// Le nom d'un appareil reçu commence toujours par celui de son membre : seul, il pourrait être
/// celui d'une machine que d'autres programmes cherchent, comme `nas` ou `wpad`.
fn device_name(member: &str, name: &str) -> String {
    let prefix = format!("{member}-");
    if name.starts_with(&prefix) {
        return name.to_owned();
    }
    // Assez court pour un nom simple, même numéroté.
    let member: String = member.chars().take(30).collect();
    let name: String = name.chars().take(25).collect();
    let same = member == name || member.ends_with(&format!("-{name}"));
    format!("{}-{}", member.trim_end(), if same { "pc" } else { &name })
}

/// Ce nom, puis d'autres au cas où il est pris.
fn numbered(name: &str) -> impl Iterator<Item = String> {
    let others = (2..50).map(move |number| format!("{name}-{number}"));
    [name.to_owned()].into_iter().chain(others)
}

fn random_secret() -> Result<Secret, Refusal> {
    Secret::random().map_err(|error| Refusal::SaveFailed(error.to_string()))
}

/// Une clé passe par l'entrée et la sortie, jamais par les arguments, que tous peuvent lire.
fn wg(command: &str, input: &str) -> io::Result<String> {
    use io::Write as _;

    let mut wg = Command::new("wg")
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = wg.stdin.take().expect("stdin is piped");
    // `wg genkey` ne lit rien, et peut déjà être parti.
    _ = stdin.write_all(input.as_bytes());
    drop(stdin);
    let output = wg.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!("wg {command} failed")));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

pub fn unix_time() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default().as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::Catalog;

    fn key(number: u8) -> Key {
        Key([number; 32])
    }

    fn relay() -> Relay {
        Relay {
            own_key: key(1),
            control: Ipv4Addr::new(10, 91, 0, 1),
            admin: true,
            registered: true,
            peers: BTreeMap::new(),
            invitations: BTreeMap::new(),
            joins: BTreeMap::new(),
            separated: BTreeSet::new(),
            cancelled: BTreeSet::new(),
        }
    }

    fn store(relay: Relay) -> Store {
        let config = WireguardConfig {
            private_key: SecretKey::try_from(key(9).to_string()).unwrap(),
            addresses: vec!["10.91.0.2".parse().unwrap()],
            mtu: None,
            server_key: wireguard::Key::try_from(key(8).to_string()).unwrap(),
            preshared_key: None,
            endpoint: Endpoint::try_from("192.0.2.1:51877".to_owned()).unwrap(),
            dns: Vec::new(),
            carries: Default::default(),
        };
        let mut store = Store::default();
        let link = Imported::from(&config).with_relay(relay);
        store.add_link("lq-relais".to_owned(), link, None);
        store
    }

    fn invited(step: Step) -> Invited {
        Invited {
            secret: Secret::random().unwrap(),
            member: "bob".to_owned(),
            group: "amis".to_owned(),
            created_member: false,
            expires: unix_time() + 60,
            step,
            phone: None,
        }
    }

    /// L'appareil de bob a été retiré avant que le relais ne sache qu'il est accepté.
    #[test]
    fn a_removed_device_is_never_accepted_afterwards() {
        let context = Context {
            relay: key(8),
            inviter: key(1),
            guest: key(2),
        };
        let address = Ipv4Addr::new(10, 91, 0, 3);
        let secret = Secret::random().unwrap();
        let reply = secret.seal_acceptance(&Acceptance { address }, &context);
        let accepted = invited(Step::Accepted {
            key: key(2),
            device: "bob-pc".to_owned(),
            reply: reply.unwrap(),
        });
        let ticket = accepted.secret.ticket();
        let mut relay = relay();
        relay.peers.insert(key(2), address);
        relay.invitations.insert(ticket, accepted);
        let mut store = store(relay);
        // Il est encore membre du groupe : seul son appareil est parti.
        let (group, member) = ("amis".to_owned(), "bob".to_owned());
        let add = Change::GroupAdd {
            group: group.clone(),
        };
        for change in [add, Change::MemberAdd { group, member }] {
            let applied = store.apply(&change, &[], &Catalog::builtin());
            assert!(applied.is_ok());
        }
        reconcile(&mut store);
        let relay = relay_mut(&mut store, "lq-relais").unwrap();
        let tasks = relay.tasks(key(8), Ipv4Addr::new(10, 91, 0, 2), "pc");
        assert_eq!(
            tasks,
            [Ask::Cancel { ticket }, Ask::Separate { key: key(2) }]
        );
        assert_eq!(store.to_separate("lq-relais"), 1);
    }

    #[test]
    fn cancelled_invitations_are_bounded() {
        let mut relay = relay();
        for _ in 0..500 {
            relay.cancelled.insert(Secret::random().unwrap().ticket());
        }
        let mut store = store(relay);
        reconcile(&mut store);
        let relay = relay_mut(&mut store, "lq-relais").unwrap();
        assert_eq!(relay.cancelled.len(), MAX_CANCELLED);
    }

    #[test]
    fn a_guest_keeps_the_address_the_relay_has_for_it() {
        let [given, other] = [3, 4].map(|last| Ipv4Addr::new(10, 91, 0, last));
        assert!(is_expected(given, Some(given), None));
        assert!(!is_expected(given, Some(other), None));
        assert!(is_expected(given, Some(other), Some(given)));
        assert!(!is_expected(given, Some(given), Some(other)));
        assert!(!is_expected(given, None, None));
    }

    #[test]
    fn a_received_device_name_starts_with_its_member() {
        for (member, name, expected) in [
            ("bob", "nas", "bob-nas"),
            ("bob", "bob", "bob-pc"),
            ("bob", "bob-tour", "bob-tour"),
            // Pas seulement les premières lettres.
            ("r", "router", "r-router"),
            ("relais-tour", "tour", "relais-tour-pc"),
        ] {
            assert_eq!(device_name(member, name), expected);
        }
        let long = device_name(&"é".repeat(63), &"x".repeat(40));
        assert!(is_valid_name(&format!("{long}-49")));
    }
}
