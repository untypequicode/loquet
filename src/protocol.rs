//! Le dialogue entre `loquet` et `loquetd` : une demande puis une réponse, chacune
//! sur une ligne de JSON.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

use loquet_control::{Answer, Key as PublicKey, Refusal as RelayRefusal, Request as Ask, Ticket};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    check::{Check, Question},
    wireguard::{Endpoint, Key, Mtu, WireguardConfig},
};

/// Le même chemin que dans le module NixOS.
pub const SOCKET_PATH: &str = "/run/loquet/loquetd.sock";

/// `loquetd` le réécrit, vide, quand les ouvertures, les groupes, les conflits ou Mes
/// PC changent : l'interface, `loquet notify` et systemd le surveillent. Le même chemin
/// que dans le module NixOS.
pub const OPENINGS_CHANGED_PATH: &str = "/run/loquet/openings-changed";

/// Au-delà, le message est refusé : `loquetd` tourne en root et ne doit pas
/// pouvoir être saturé.
const MAX_MESSAGE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Status,
    Change(Change),
    /// Ouvre un groupe, ou une partie, maintenant et pour une durée.
    Open {
        group: String,
        scope: Scope,
        lasting: Lasting,
    },
    /// Ajoute du temps à une ouverture en cours, sans jamais rien rouvrir.
    Extend {
        group: String,
        scope: Scope,
        seconds: u64,
        /// Le numéro de l'ouverture qui doit être encore celle-là.
        opening: Option<u64>,
    },
    /// Ferme les ouvertures comprises dans cette partie du groupe. Un groupe
    /// permanent reste fermé jusqu'à sa réouverture ou au redémarrage.
    Close {
        group: String,
        scope: Scope,
    },
    /// Coupe tous les groupes, jusqu'à [`Request::LiftLockdown`].
    Lockdown,
    LiftLockdown,
    /// Crée un lien à partir d'une config WireGuard.
    Import {
        link: String,
        config: WireguardConfig,
    },
    /// Oublie un lien importé et sa clé. Ferme les groupes qui l'utilisent.
    LinkRemove {
        link: String,
        /// Même si son relais ne sait pas encore qui en est parti.
        #[serde(default)]
        force: bool,
    },
    /// Invite quelqu'un par un relais, et en fait un membre, encore sans appareil.
    RelayInvite {
        member: String,
        /// Sans choix, celui qui porte le nom du lien, créé au besoin.
        group: Option<String>,
        /// Inutile s'il n'y a qu'un relais.
        relay: Option<String>,
        seconds: u32,
        /// La clé publique d'un appareil sans Loquet, comme un téléphone. Le relais l'accepte
        /// tout de suite, et personne n'a à répondre.
        #[serde(default)]
        phone: Option<PublicKey>,
    },
    /// Accepte une invitation. L'invitant devient un membre quand il a répondu.
    RelayJoin {
        code: String,
        /// Le nom du nouveau lien, si ce PC n'est pas déjà sur ce relais.
        link: Option<String>,
        member: Option<String>,
        group: Option<String>,
    },
    /// Annule ce qui est en attente avec ce membre.
    RelayCancel {
        member: String,
        /// Une seule invitation, donnée ou reçue. Celle qui est reçue se passe du membre.
        #[serde(default)]
        only: Option<Ticket>,
    },
    /// Ajoute un téléphone que le serveur d'un lien connaît déjà, d'après le fichier que ce
    /// serveur lui a donné. Sa clé privée n'en sort pas.
    PhoneAdd {
        member: String,
        device: String,
        /// Créé au besoin, sur ce lien.
        group: String,
        link: String,
        server_key: Key,
        /// La clé publique du téléphone.
        key: Key,
        address: Ipv4Addr,
    },
    RelayList,
    /// Où en est une invitation, d'après son numéro.
    RelayProgress(Ticket),
    /// Ce qu'il y a à demander aux relais. Pour `loquet-relay-sync` seulement, comme la
    /// suivante.
    RelayWork,
    RelayAnswer {
        link: String,
        ask: Ask,
        answer: Answer,
    },
    /// Fait passer tout Internet par ce lien, à la place d'un autre s'il y en a un.
    VpnOn {
        link: String,
    },
    VpnOff,
    /// Joint le serveur d'un lien à une autre adresse de son nom. Pour `loquet-servers`
    /// seulement.
    UseServer {
        link: String,
        address: IpAddr,
    },
    /// Remet le pare-feu et les liens en accord avec les ouvertures.
    Refresh,
    /// Le catalogue des services.
    Services,
    Links,
    /// Ce que donnerait ce changement, sans le faire.
    Preview(Change),
    Check(Question),
    /// De quoi écrire un groupe limité en code Nix.
    Export {
        group: String,
    },
    /// Les adresses de ce PC où servir un partage, et les ports à éviter.
    ShareWay {
        with: Recipient,
    },
    /// Ouvre un port à ceux avec qui le partage est fait. Pour le serveur du partage, qui y
    /// écoute déjà. L'interface la remplit aussi, sans port, pour lancer ce serveur.
    Share {
        with: Recipient,
        path: String,
        is_folder: bool,
        port: u16,
        /// Celles de ce PC où il écoute.
        addresses: Vec<IpAddr>,
        seconds: u64,
    },
    /// Le serveur du partage écoute aussi à ces adresses, parmi [`Share::to_serve`].
    ShareServe {
        number: u64,
        addresses: Vec<IpAddr>,
    },
    ShareExtend {
        number: u64,
        seconds: u64,
        /// Voir [`Share::opening`].
        opening: Option<u64>,
    },
    ShareStop {
        number: u64,
    },
    /// Les partages en cours.
    Shares,
    /// Ce qu'un membre joint ici, d'après l'adresse de son appareil et celle de ce PC qu'il a
    /// jointe. Pour le serveur de la page des membres seulement.
    MemberPage {
        from: IpAddr,
        own: IpAddr,
    },
    /// Après [`Response::PasswordNeeded`] : quelqu'un peut répondre à polkit.
    ReadyForPassword,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    /// Le changement est fait et conservé.
    Changed {
        /// Les membres retirés d'un groupe.
        removed: Vec<RemovedMember>,
        /// Les services sensibles que contient ce qui vient d'être ajouté.
        #[serde(default)]
        sensitive: Vec<String>,
    },
    /// Tout est coupé.
    LockedDown {
        /// Pourquoi la coupure ne tiendra pas après un redémarrage.
        not_saved: Option<String>,
    },
    /// Le mot de passe est nécessaire. Le client répond
    /// [`Request::ReadyForPassword`], puis reçoit la vraie réponse.
    PasswordNeeded {
        /// Les services sensibles concernés.
        sensitive: Vec<String>,
    },
    Services(Vec<CatalogEntry>),
    Links(Vec<LinkInfo>),
    /// Le tunnel complet est en place.
    FullTunnel(FullTunnel),
    /// Le changement est possible.
    Preview {
        /// Les services sensibles que contient ce qu'il ajoute.
        sensitive: Vec<String>,
        /// Le mot de passe sera demandé.
        password: bool,
    },
    Check(Check),
    /// L'invitation est en route, sous ce numéro.
    RelayStarted(Ticket),
    /// Le téléphone est ajouté.
    PhoneAdded(PhoneRoute),
    RelayProgress(Progress),
    Relays(Vec<RelayInfo>),
    RelayWork(Vec<RelayTask>),
    RelayAnswered {
        /// Faux si rien n'a changé.
        news: bool,
    },
    Export(Box<Export>),
    ShareWay {
        addresses: Vec<IpAddr>,
        /// Ceux d'un accès sensible ou d'un autre partage.
        avoid: Vec<PortRange>,
    },
    Shared(Share),
    Shares(Vec<Share>),
    MemberPage(MemberView),
    /// Rien n'a changé.
    Refused(Refusal),
    /// Demande illisible, par exemple après une mise à jour d'un seul des deux
    /// programmes.
    BadRequest,
}

/// Ceux avec qui un partage est fait.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recipient {
    OwnDevices,
    /// Un seul des appareils de Mes PC.
    OwnDevice(String),
    Member(String),
    Group(String),
}

impl Recipient {
    /// Vrai pour Mes PC, ou l'un d'eux : une coupure d'urgence ne les coupe pas.
    pub fn is_own(&self) -> bool {
        matches!(self, Self::OwnDevices | Self::OwnDevice(_))
    }
}

/// Un fichier ou un dossier servi en lecture seule à quelqu'un, pour une durée.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Share {
    /// Celui qu'on tape. Il ne change pas, et ne ressert pas avant un redémarrage.
    pub number: u64,
    /// Comme [`Opening::id`] : il change à chaque prolongation.
    pub opening: u64,
    pub with: Recipient,
    pub path: String,
    pub is_folder: bool,
    pub port: u16,
    pub seconds_left: u64,
    pub seconds_given: u64,
    /// Faux pendant une coupure d'urgence : le serveur tourne, mais personne ne le joint.
    pub active: bool,
    /// Ce qu'il faut ouvrir de l'autre côté.
    pub urls: Vec<String>,
    /// La même chose par le nom de ce PC, pour un Loquet ou un Tailscale qui le connaît.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_name: Option<String>,
    /// Celles de ce PC où le partage est servi.
    pub addresses: Vec<IpAddr>,
    /// Celles qui viennent d'apparaître, encore fermées : son serveur n'y écoute pas.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to_serve: Vec<IpAddr>,
    /// Ceux qui peuvent le joindre.
    pub readers: Vec<Reader>,
    /// Le nom que Tailscale donne à ce PC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_name: Option<String>,
}

/// Un membre, ou un appareil de Mes PC, qui peut joindre un partage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reader {
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

/// Ce qu'un seul membre joint sur ce PC en ce moment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemberView {
    /// Le nom de ce PC.
    pub pc: String,
    pub open: Vec<MemberAccess>,
    pub shares: Vec<Share>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemberAccess {
    pub service: Option<String>,
    pub protocol: Protocol,
    pub ports: PortRange,
    /// Absent si c'est sans limite.
    pub seconds_left: Option<u64>,
}

/// Une demande à porter à un relais, dans la session de ce lien.
#[derive(Debug, Serialize, Deserialize)]
pub struct RelayTask {
    pub link: String,
    pub from: Ipv4Addr,
    pub to: SocketAddrV4,
    pub ask: Ask,
}

/// Où en est une invitation, donnée ou reçue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Progress {
    /// Le relais n'a pas encore répondu.
    Contacting,
    /// Le code à donner.
    Ready {
        code: String,
        /// Ce PC n'administre pas le relais : l'invité doit déjà y être.
        only_known: bool,
    },
    /// Le relais a transmis, et l'autre PC n'a pas encore répondu.
    Waiting,
    Joined {
        link: String,
        /// L'invitant. Absent si l'invitation vient du relais lui-même.
        member: Option<String>,
        /// Ce PC peut maintenant inviter quelqu'un.
        admin: bool,
    },
    /// L'appareil sans Loquet est ajouté.
    Phone(PhoneLink),
    Failed(RelayFailure),
}

/// Ce qu'il faut à un appareil sans Loquet pour joindre ce PC par un relais, sauf sa clé
/// privée.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhoneLink {
    /// Son nom ici.
    pub device: String,
    pub address: Ipv4Addr,
    pub relay: PublicKey,
    pub endpoint: String,
    pub control: Ipv4Addr,
    pub pc: PublicKey,
    pub pc_address: Ipv4Addr,
    /// Le port de la page des membres de ce PC, s'il en a une.
    #[serde(default)]
    pub page: Option<u16>,
}

/// Où un téléphone joint ce PC par le serveur d'un lien.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhoneRoute {
    pub pc_address: Ipv4Addr,
    /// Le port de la page des membres de ce PC, s'il en a une.
    pub page: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayFailure {
    /// Par le relais.
    Refused(RelayRefusal),
    /// Ce qui est arrivé n'a pas été écrit par celui qui a le code, pour cette clé.
    Tampered,
    /// L'adresse de l'autre PC sert déjà ici, ou ne peut pas servir.
    UnsafeAddress,
    /// Le groupe ou le lien a changé entre-temps.
    CannotAdd,
    /// Le groupe ouvre en ce moment un accès sensible, et personne n'est là pour l'approuver.
    SensitiveOpen,
}

/// Un relais, sans aucun secret.
#[derive(Debug, Serialize, Deserialize)]
pub struct RelayInfo {
    pub link: String,
    /// Celle de ce PC.
    pub address: Option<IpAddr>,
    pub endpoint: String,
    pub admin: bool,
    /// Ceux que ce lien joint, avec le nom de leur appareil.
    pub members: Vec<(String, String)>,
    /// Ceux dont on attend la réponse.
    pub invited: Vec<RelayGuest>,
    /// Ceux qui ont invité ce PC, et n'ont pas encore répondu.
    pub joining: Vec<RelayGuest>,
    /// Les PC retirés que le relais n'a pas encore séparés de celui-ci.
    pub to_separate: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RelayGuest {
    pub member: String,
    pub seconds_left: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    /// Mes PC : ceux que déclare NixOS, puis la dernière liste connue de Tailscale. Absent si
    /// ce PC n'a ni l'un ni l'autre.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_devices: Option<Vec<Device>>,
    /// La coupure d'urgence est en cours : aucun groupe n'est actif.
    pub lockdown: bool,
    pub groups: Vec<Group>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<Conflict>,
    /// Les noms simples des membres et de leurs appareils.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<Name>,
    /// Les appareils d'autres comptes Tailscale qui ne sont encore à aucun membre.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_devices: Vec<SharedDevice>,
    /// Le tunnel complet en cours. La coupure d'urgence n'y touche pas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_tunnel: Option<FullTunnel>,
    /// Les liens qui peuvent servir de tunnel complet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub full_tunnel_links: Vec<String>,
    /// Les liens qui ne tournent que loin d'un réseau connu.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub away_links: Vec<AwayLink>,
    /// Les partages en cours.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<Share>,
}

/// Tout Internet par un lien, en plus de ses membres.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FullTunnel {
    pub link: String,
    pub state: TunnelState,
    /// Les serveurs DNS déclarés. Vide si ce PC garde les siens, joints par le tunnel.
    pub dns: Vec<IpAddr>,
    /// Faux si le lien n'a pas d'IPv6 : elle est alors bloquée vers Internet.
    pub ipv6: bool,
    /// Le réseau local reste joignable.
    pub allow_lan: bool,
    pub on_failure: OnFailure,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    Off,
    /// Le serveur n'a pas encore répondu. Internet est bloqué en attendant.
    Connecting,
    Active,
    /// Le tunnel est tombé, et Internet avec lui.
    Blocked,
    /// Le tunnel est tombé, et Internet passe à côté.
    Direct,
}

/// Que faire d'Internet quand le tunnel complet tombe.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnFailure {
    #[default]
    Block,
    Direct,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AwayLink {
    pub link: String,
    /// Absent sans réseau : rien ne change alors pour le lien.
    pub place: Option<Place>,
    pub running: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// Sur le réseau connu.
    Home,
    Away,
}

/// Le nom simple d'un membre, d'un appareil ou d'une machine de Mes PC, comme dans `http://<nom>:3000`. Il ne dit
/// rien de l'accès : il existe aussi quand le groupe est éteint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Name {
    pub member: String,
    /// Absent pour le nom du membre lui-même, qui mène à son appareil principal.
    pub device: Option<String>,
    /// `member` est alors un appareil de Mes PC déclaré dans NixOS.
    #[serde(default, skip_serializing_if = "is_false")]
    pub own_device: bool,
    /// Pour un membre, son appareil principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<String>,
    /// Ce qu'il faut taper. Absent si le nom ne mène nulle part.
    pub host: Option<String>,
    pub addresses: Vec<IpAddr>,
    /// Pourquoi il n'y a pas de nom.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<NameProblem>,
    /// L'hôte de NixOS qui partage une de ces adresses : systemd-resolved donne alors
    /// aussi les autres adresses de cet hôte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shares_address_with: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameProblem {
    /// Aucun nom d'hôte ne peut en être tiré.
    Unusable,
    /// Ce nom d'hôte désigne déjà autre chose.
    Taken(String, NameOwner),
    /// Le membre a plusieurs appareils, et aucun n'est le principal.
    NoPrimary,
    /// Pas d'appareil, ou aucune adresse utilisable.
    NoAddress,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameOwner {
    /// Ce PC, y compris `localhost`.
    ThisPc,
    /// Un hôte déclaré dans NixOS.
    DeclaredHost,
    /// Un appareil de Mes PC.
    OwnDevice,
    Member(String),
    Device {
        member: String,
        device: String,
    },
}

/// Un groupe limité, réduit à ce que le module NixOS accepte.
#[derive(Debug, Serialize, Deserialize)]
pub struct Export {
    pub group: Group,
    /// Le nom du lien dans NixOS.
    pub link: String,
    /// Le lien importé, que NixOS ne connaît pas encore.
    pub imported: Option<ImportedLink>,
    /// Les clés des appareils, si le lien passe par un relais.
    #[serde(default)]
    pub public_keys: BTreeMap<IpAddr, Key>,
    /// Retirées du groupe : le lien passe par un relais, et on ne sait pas à quelle clé elles
    /// mènent.
    #[serde(default)]
    pub without_key: Vec<IpAddr>,
    /// Les services du groupe que ni NixOS ni Loquet ne connaissent.
    pub services: Vec<Service>,
    /// L'appareil principal des membres exportés avec plusieurs appareils.
    pub primaries: BTreeMap<String, String>,
    /// NixOS a déjà un groupe de ce nom.
    pub declared_twice: bool,
    /// Retirées du groupe : ce PC ne peut pas les joindre par le lien.
    pub unreachable: Vec<IpAddr>,
    /// Retirés du groupe : ils n'existent plus et ne laissaient rien passer.
    pub lost_services: Vec<String>,
    /// Les appareils qui perdent leur lien Tailscale : un groupe de NixOS n'en a pas.
    #[serde(default)]
    pub without_tailscale: Vec<String>,
}

/// De quoi déclarer un lien importé dans NixOS. Ses clés ne sortent jamais de Loquet.
#[derive(Debug, Serialize, Deserialize)]
pub struct ImportedLink {
    pub name: String,
    /// Les adresses de ce PC.
    pub addresses: Vec<IpAddr>,
    pub server_key: Key,
    pub endpoint: Endpoint,
    pub mtu: Option<Mtu>,
    pub has_preshared_key: bool,
    /// Il peut servir de tunnel complet.
    #[serde(default)]
    pub full_tunnel: bool,
    /// Pour le tunnel complet seulement.
    #[serde(default)]
    pub dns: Vec<IpAddr>,
}

/// L'adresse d'un membre qui sert déjà sur le réseau de ce PC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Conflict {
    pub member: String,
    pub device: String,
    pub address: IpAddr,
    pub kind: ConflictKind,
}

/// Sauf pour [`ConflictKind::LocalNetwork`], l'adresse est refusée, ou désactivée tant
/// que le conflit dure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    /// Dans la plage de cette interface : le lien l'emporte pour cette seule adresse.
    LocalNetwork(String),
    /// La même chose, pour une adresse reçue par un relais : personne ici ne l'a choisie, et
    /// elle est refusée.
    ReceivedOnLocalNetwork(String),
    OwnAddress,
    /// Un appareil de Mes PC, que déclare NixOS.
    OwnDevice,
    Gateway,
    /// Un serveur dont ce lien a besoin : il passerait dans lui-même.
    WireguardServer,
    /// Seulement s'il est sur le réseau local.
    DnsServer,
    /// Dans le doute, rien ne passe.
    UnreadableNetwork,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    /// Déclaré dans NixOS, et actif dès le démarrage.
    pub permanent: bool,
    /// Éteint, un groupe ne laisse rien passer.
    pub active: bool,
    /// Le lien WireGuard par lequel on joint les membres. Sans lui, l'interface de
    /// Tailscale si un appareil y est ; absent sinon.
    pub link: Option<String>,
    /// Les ouvertures en cours. Aucune pour un groupe permanent qui n'a pas été fermé.
    #[serde(default)]
    pub openings: Vec<Opening>,
    pub members: Vec<Member>,
    pub incoming: Access,
    pub outgoing: Access,
    /// Les services sensibles que ce PC expose quand le groupe est actif.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive: Vec<String>,
    /// Les autorisations qui donnent chacune un accès sensible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive_permissions: Vec<SensitivePermission>,
}

impl Group {
    /// Chaque autorisation, telle qu'on peut l'ouvrir seule : d'abord celles du groupe,
    /// puis celles de chaque membre.
    pub fn permissions(&self) -> Vec<Scope> {
        let mut scopes = Vec::new();
        for (direction, access) in [
            (Direction::Incoming, &self.incoming),
            (Direction::Outgoing, &self.outgoing),
        ] {
            match access {
                Access::All => scopes.push((None, direction, Target::All)),
                Access::Only(ports) => {
                    scopes.extend(ports.targets().map(|target| (None, direction, target)));
                }
            }
        }
        for member in &self.members {
            for (direction, ports) in [
                (Direction::Incoming, &member.incoming),
                (Direction::Outgoing, &member.outgoing),
            ] {
                let targets = ports.targets();
                scopes.extend(targets.map(|target| (Some(member.name.clone()), direction, target)));
            }
        }
        scopes
            .into_iter()
            .map(|(member, direction, target)| Scope {
                member,
                permission: Some(Reach { direction, target }),
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensitivePermission {
    #[serde(flatten)]
    pub scope: Scope,
    /// Les services sensibles qu'elle laisse joindre.
    pub services: Vec<String>,
}

/// Un nom donné à des ports, commun à tous les groupes.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Service {
    pub name: String,
    pub tcp: Vec<PortRange>,
    pub udp: Vec<PortRange>,
    pub sensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    #[serde(flatten)]
    pub service: Service,
    pub origin: Origin,
}

/// D'où vient un service, et donc qui peut le changer.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Ajouté par le propriétaire.
    Owner,
    /// Déclaré dans NixOS.
    Nixos,
    /// Fourni avec Loquet.
    Builtin,
}

/// Un lien, sans ses clés secrètes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkInfo {
    pub name: String,
    /// Déclaré dans NixOS, sinon importé.
    pub in_nixos: bool,
    /// Les adresses de ce PC.
    pub addresses: Vec<IpAddr>,
    /// Le serveur et son port. Absent s'il se connecte à ce PC.
    pub endpoint: Option<String>,
    /// Le port où ce PC l'attend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    /// S'il peut servir de tunnel complet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_tunnel: Option<FullTunnel>,
    /// Le serveur transmet sans pouvoir lire : chaque appareil a sa clé.
    #[serde(default, skip_serializing_if = "is_false")]
    pub relay: bool,
    /// La clé publique du serveur, qui dit quel lien va avec un fichier WireGuard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
}

impl LinkInfo {
    /// Le serveur, sinon le port où ce PC l'attend, comme `UDP 51871`.
    pub fn end(&self) -> String {
        let port = self.listen_port.map(|port| format!("UDP {port}"));
        self.endpoint.clone().or(port).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub devices: Vec<Device>,
    /// Les autorisations de ce seul membre, ajoutées à celles du groupe.
    #[serde(default)]
    pub incoming: Ports,
    #[serde(default)]
    pub outgoing: Ports,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    /// Pour un membre, celles sur le lien WireGuard du groupe.
    pub addresses: Vec<IpAddr>,
    /// Le même appareil sur Tailscale, avec les mêmes autorisations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale: Option<TailscaleDevice>,
    /// Le lien préféré, si le propriétaire l'a choisi. Sinon WireGuard, s'il y en a un.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred: Option<LinkKind>,
}

/// Reconnu à son numéro et à son compte : un nom et une adresse peuvent changer de
/// machine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TailscaleDevice {
    pub id: String,
    pub account_id: i64,
    /// Vide si Tailscale ne montre plus cet appareil : il est alors bloqué.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<IpAddr>,
}

/// Un appareil d'un autre compte Tailscale, que ce PC peut joindre.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SharedDevice {
    /// Celui de Tailscale, qui ne resservira pas.
    pub id: String,
    pub name: String,
    pub account_id: i64,
    /// Le nom de ce compte, s'il est connu et affichable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    #[default]
    Wireguard,
    Tailscale,
}

fn is_false(value: &bool) -> bool {
    !value
}

impl fmt::Display for LinkKind {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(match self {
            Self::Wireguard => "WireGuard",
            Self::Tailscale => "Tailscale",
        })
    }
}

/// La partie d'un groupe concernée par une ouverture ou une fermeture.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    /// Un seul membre, ou tous.
    pub member: Option<String>,
    /// Une seule autorisation, ou toutes.
    pub permission: Option<Reach>,
}

/// Ce qu'une autorisation permet de joindre.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reach {
    pub direction: Direction,
    pub target: Target,
}

/// La plus longue durée d'une ouverture : un an.
pub const MAX_SECONDS: u64 = 365 * 24 * 60 * 60;

/// Jusqu'à quand ouvrir.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lasting {
    /// La durée habituelle, ou sans fin pour rouvrir un groupe permanent.
    Default,
    Seconds(u64),
    UntilReboot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Opening {
    /// Change aussi à chaque prolongation : une demande faite pour l'ancienne échéance
    /// ne vaut plus.
    #[serde(default)]
    pub id: u64,
    #[serde(flatten)]
    pub scope: Scope,
    /// Absent si l'ouverture dure jusqu'au redémarrage.
    pub seconds_left: Option<u64>,
    /// Ce que valait `seconds_left` à l'ouverture ou à la dernière prolongation.
    #[serde(default)]
    pub seconds_given: Option<u64>,
}

/// Un changement des groupes limités.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    GroupAdd {
        group: String,
    },
    GroupRename {
        group: String,
        new_name: String,
    },
    /// Choisit le lien par lequel on joint les membres.
    GroupLink {
        group: String,
        link: String,
    },
    GroupRemove {
        group: String,
    },
    MemberAdd {
        group: String,
        member: String,
    },
    MemberRemove {
        group: String,
        member: String,
    },
    /// Crée l'appareil, ou lui ajoute des adresses.
    DeviceAdd {
        member: String,
        device: String,
        addresses: Vec<IpAddr>,
    },
    /// Sans adresse, tout l'appareil est retiré.
    DeviceRemove {
        member: String,
        device: String,
        addresses: Vec<IpAddr>,
    },
    DeviceRename {
        member: String,
        device: String,
        new_name: String,
    },
    /// Associe un appareil Tailscale partagé, et crée au besoin l'appareil du membre.
    DeviceAttach {
        member: String,
        device: String,
        /// Son nom, une de ses adresses ou son numéro.
        shared: String,
    },
    DeviceDetach {
        member: String,
        device: String,
    },
    /// Choisit le lien auquel mène le nom de l'appareil.
    DevicePrefer {
        member: String,
        device: String,
        link: LinkKind,
    },
    /// Choisit l'appareil auquel mène le nom du membre.
    MemberPrimary {
        member: String,
        device: String,
    },
    PermissionAdd(Permission),
    PermissionRemove(Permission),
    /// Crée le service, ou lui ajoute des ports.
    ServiceAdd {
        service: String,
        ports: Vec<(Protocol, PortRange)>,
        except: Vec<Exclusion>,
    },
    /// Sans port, tout le service est retiré.
    ServiceRemove {
        service: String,
        ports: Vec<(Protocol, PortRange)>,
    },
    /// Marque le service comme sensible, ou retire ce marqueur.
    ServiceMark {
        service: String,
        sensitive: bool,
    },
}

/// Le droit, pour un groupe ou l'un de ses membres, de joindre des ports dans un sens.
#[derive(Debug, Serialize, Deserialize)]
pub struct Permission {
    pub group: String,
    /// Le membre seul concerné, ou tout le groupe.
    pub member: Option<String>,
    pub direction: Direction,
    pub target: Target,
    /// Ce qu'il faut retirer d'une plage de ports.
    #[serde(default)]
    pub except: Vec<Exclusion>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Exclusion {
    Ports(PortRange),
    /// Les ports qu'a ce service au moment de la demande.
    Service(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// Tout, ce qui n'existe que pour le sortant d'un groupe.
    All,
    Ports(Protocol, PortRange),
    Service(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RemovedMember {
    pub name: String,
    /// Les autres groupes limités où il est encore.
    pub still_in: Vec<String>,
    /// Les liens par lesquels on joignait ses appareils.
    #[serde(default)]
    pub links: Vec<LinkKind>,
    /// Un de ses appareils était joint par un relais, qui l'oubliera aussi.
    #[serde(default)]
    pub relay: bool,
}

/// Pourquoi un changement n'a pas été fait.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// Le groupe est déclaré dans NixOS.
    PermanentGroup(String),
    /// Le membre n'existe que dans des groupes déclarés dans NixOS.
    PermanentMember(String),
    UnknownGroup(String),
    GroupExists(String),
    UnknownMember(String),
    AlreadyMember(String),
    NotMember(String),
    UnknownDevice(String),
    UnknownAddress(IpAddr),
    UnknownPermission,
    InvalidName(String),
    /// Le mot de passe n'a pas été donné.
    NotAuthorized,
    /// Personne n'a pu demander le mot de passe : ni bureau, ni terminal.
    NoAgent,
    /// Le groupe visé a disparu pendant l'attente du mot de passe.
    GroupReplaced(String),
    /// Trop de demandes attendent un mot de passe.
    Busy,
    SaveFailed(String),
    UnknownLink(String),
    LinkExists(String),
    /// Le lien est déclaré dans NixOS.
    PermanentLink(String),
    /// Le groupe n'a pas de lien choisi, et il n'y en a pas exactement un.
    NoLink(String),
    /// Le groupe permanent n'a pas été fermé.
    AlwaysOpen(String),
    /// NixOS a un groupe du même nom, qui resterait ouvert.
    DeclaredTwice(String),
    /// Ce qui est à fermer est ouvert avec davantage.
    WiderOpening,
    FilterFailed(String),
    /// L'ouverture à prolonger n'est pas, ou n'est plus, en cours.
    NotOpen,
    /// L'ouverture à prolonger dure jusqu'au redémarrage.
    NoEnd,
    /// Rien ne s'ouvre pendant une coupure d'urgence.
    Lockdown,
    /// Il n'y a pas de coupure d'urgence à lever.
    NoLockdown,
    /// Le pare-feu n'a pas appliqué la coupure d'urgence.
    LockdownFailed(String),
    UnknownService(String),
    /// Le service est déclaré dans NixOS.
    PermanentService(String),
    /// Le service est fourni avec Loquet.
    BuiltinService(String),
    /// Le service est autorisé dans ces groupes.
    ServiceInUse(Vec<String>),
    /// Le service n'a pas exactement cette plage de ports.
    UnknownPort(PortRange),
    /// Les exclusions ne laissent aucun port.
    NothingLeft,
    /// Ces services sensibles seraient ouverts plus de 8 h.
    SensitiveTooLong(Vec<String>),
    /// Pendant l'attente du mot de passe, la demande s'est mise à ouvrir davantage.
    ChangedWhileWaiting,
    AddressConflict(IpAddr, ConflictKind),
    /// Le nom demandé ne peut pas servir de nom simple.
    NameUnavailable(String, NameProblem),
    CheckFailed(String),
    /// Aucun appareil Tailscale d'un autre compte n'a ce nom, cette adresse ou ce numéro.
    UnknownShared(String),
    AmbiguousShared(String),
    /// Cet appareil Tailscale est déjà celui de ce membre, sous ce nom.
    AttachedElsewhere {
        member: String,
        device: String,
    },
    /// L'appareil du membre est déjà associé à un autre appareil Tailscale.
    OtherAttachment(String),
    LinkNotOnDevice(String, LinkKind),
    /// Le lien du groupe vient d'une invitation : sa clé ne quitte jamais ce PC.
    OnlyRelay(String),
    /// Ce n'est pas un code d'invitation, ou il en manque un morceau.
    UnreadableInvitation,
    ExpiredInvitation,
    /// Elle vient de ce PC.
    OwnInvitation,
    /// L'invitant n'administre pas le relais, et ce PC n'y est pas encore.
    OnlyKnownPcs,
    /// Rien n'est en attente avec ce membre.
    NoInvitation(String),
    NoRelay,
    SeveralRelays,
    NotRelay(String),
    InvalidLinkName(String),
    /// Le groupe est joint par un autre lien.
    OtherLink(String),
    /// Ce fichier de téléphone est pour un autre serveur que celui de ce lien.
    OtherServer(String),
    /// Ce fichier est celui de ce PC, pas d'un téléphone.
    OwnConfig(String),
    /// L'application n'accepte qu'une adresse voisine de celle de ce PC.
    TooFar(IpAddr),
    AddressTaken {
        address: IpAddr,
        member: String,
        device: String,
    },
    /// Ce membre a déjà un appareil de ce nom, à une autre adresse.
    DeviceExists(String),
    /// Le relais ne sait pas encore que ces PC, dont voici le nombre, sont séparés de celui-ci.
    RelayPending(usize),
    /// Ces membres sont encore joints par ce relais, qui doit l'apprendre avant.
    RelayInUse(Vec<String>),
    /// Le groupe n'est joignable que par Tailscale, et ne peut pas aller dans NixOS.
    OnlyTailscale(String),
    /// NixOS ne permet pas d'en faire un tunnel complet.
    FullTunnelNotAllowed(String),
    /// Un relais ne transmet que d'un PC à l'autre : il ne mène pas à Internet.
    RelayIsNoTunnel(String),
    /// `loquet vpn` ne marche que sous NixOS.
    NoFullTunnelHere,
    /// La config importée ne fait pas passer tout Internet, ou Loquet n'en sait rien.
    NotWholeInternet(String),
    /// Le lien n'a pas démarré.
    LinkNotStarted(String),
    /// Le pare-feu ou les routes n'ont pas suivi.
    TunnelFailed(String),
    NoTunnel,
    /// Un autre changement du tunnel est en cours.
    TunnelBusy,
    /// Le lien à retirer est le tunnel complet en cours.
    LinkIsTunnel(String),
    /// Aucun appareil de ceux-là n'a d'adresse où le joindre.
    NobodyToShareWith,
    /// Un autre programme, un autre partage ou un accès sensible se sert de ce port.
    PortTaken(u16),
    NoFreePort,
    TooManyShares,
    UnknownShare(u64),
    /// Ce membre joint un partage fait avec tout le groupe.
    SharedWithGroup(String),
    /// Le serveur du partage n'a pas pu démarrer.
    ShareFailed(String),
}

/// Ce que les autorisations laissent passer dans un sens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    All,
    Only(Ports),
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ports {
    pub tcp: Vec<PortRange>,
    pub udp: Vec<PortRange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<Service>,
}

impl Ports {
    fn targets(&self) -> impl Iterator<Item = Target> {
        let tcp = self.tcp.iter().map(|range| (Protocol::Tcp, range));
        let udp = self.udp.iter().map(|range| (Protocol::Udp, range));
        let services = self.services.iter();
        tcp.chain(udp)
            .map(|(protocol, range)| Target::Ports(protocol, range.clone()))
            .chain(services.map(|service| Target::Service(service.name.clone())))
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        })
    }
}

/// Les deux bornes sont comprises. Un port seul est une plage d'un port.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortRange {
    pub from: u16,
    pub to: u16,
}

impl PortRange {
    pub fn contains(&self, other: &Self) -> bool {
        self.from <= other.from && other.to <= self.to
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.from <= other.to && other.from <= self.to
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        if self.from == self.to {
            write!(formatter, "{}", self.from)
        } else {
            write!(formatter, "{}-{}", self.from, self.to)
        }
    }
}

/// Un échange qui doit finir avant une échéance, quel que soit le rythme de l'autre.
pub struct Connection {
    stream: UnixStream,
    deadline: Instant,
}

impl Connection {
    pub fn new(stream: UnixStream, timeout: Duration) -> Self {
        Self {
            stream,
            deadline: Instant::now() + timeout,
        }
    }

    /// Repart pour un nouveau délai, après une attente que l'autre ne maîtrise pas.
    pub fn restart_timeout(&mut self, timeout: Duration) {
        self.deadline = Instant::now() + timeout;
    }

    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    pub fn send(&mut self, message: &impl Serialize) -> io::Result<()> {
        let mut line = serde_json::to_vec(message)?;
        line.push(b'\n');
        self.write_all(&line)
    }

    /// Un message illisible, coupé ou trop long donne [`io::ErrorKind::InvalidData`].
    pub fn receive<T: DeserializeOwned>(&mut self) -> io::Result<T> {
        let mut line = Vec::new();
        BufReader::new(self.take(MAX_MESSAGE_BYTES)).read_until(b'\n', &mut line)?;
        if line.last() != Some(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete message",
            ));
        }
        serde_json::from_slice(&line)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn time_left(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.time_left()?))?;
        self.stream.read(buffer)
    }
}

impl Write for Connection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.time_left()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Les mots que la ligne de commande lit autrement qu'un nom de service.
const RESERVED_WORDS: [&str; 3] = ["tcp", "udp", "all"];

pub fn is_valid_service_name(name: &str) -> bool {
    is_valid_name(name) && !RESERVED_WORDS.contains(&name)
}

/// Faux si le nom ne peut pas être affiché ni retapé sans ambiguïté.
pub fn is_valid_name(name: &str) -> bool {
    (1..=63).contains(&name.chars().count())
        && !name.starts_with('-')
        && name.trim() == name
        && !name.chars().any(char::is_control)
}
