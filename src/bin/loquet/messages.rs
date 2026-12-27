//! Tous les textes affichés, en français et en anglais. Un champ oublié dans une
//! langue empêche la compilation.

use std::env;

use loquet::protocol::{Conflict, ConflictKind, LinkKind, Refusal, RemovedMember};

use crate::{
    args::UsageError,
    import::ConfigError,
    names, tray,
    tui::text::{self, Texts},
};

pub struct Messages {
    pub usage: &'static str,
    pub no_groups: &'static str,
    pub no_links: &'static str,
    pub relay: &'static str,
    pub own_devices: &'static str,
    pub shared_devices: &'static str,
    pub not_on_tailscale: &'static str,
    pub permanent: &'static str,
    pub members: &'static str,
    pub incoming: &'static str,
    pub outgoing: &'static str,
    pub everything: &'static str,
    pub nothing: &'static str,
    pub unknown_command: &'static str,
    pub unexpected_argument: &'static str,
    pub not_allowed: &'static str,
    pub service_unavailable: &'static str,
    pub version_mismatch: &'static str,
    pub off: &'static str,
    pub no_devices: &'static str,
    pub missing_argument: &'static str,
    pub invalid_address: &'static str,
    pub invalid_port: &'static str,
    /// `{}` : le nom, l'adresse ou le détail concerné.
    pub permanent_group: &'static str,
    pub permanent_member: &'static str,
    pub unknown_group: &'static str,
    pub group_exists: &'static str,
    pub unknown_member: &'static str,
    pub already_member: &'static str,
    pub not_member: &'static str,
    pub unknown_device: &'static str,
    pub unknown_address: &'static str,
    pub unknown_permission: &'static str,
    pub invalid_name: &'static str,
    pub not_authorized: &'static str,
    pub group_replaced: &'static str,
    pub busy: &'static str,
    pub save_failed: &'static str,
    pub delete_config: &'static str,
    pub stop_sharing: &'static str,
    pub still_in: &'static str,
    pub invalid_duration: &'static str,
    pub unknown_link: &'static str,
    pub no_link: &'static str,
    pub always_open: &'static str,
    pub wider_opening: &'static str,
    pub filter_failed: &'static str,
    pub closed: &'static str,
    pub open: &'static str,
    pub partly_open: &'static str,
    pub openings: &'static str,
    pub whole_group: &'static str,
    pub until_reboot: &'static str,
    /// `{}` : le temps restant.
    pub time_left: &'static str,
    pub day: &'static str,
    pub not_open: &'static str,
    pub no_end: &'static str,
    pub ending_soon: &'static str,
    pub extend_button: &'static str,
    pub not_extended: &'static str,
    /// En tête de `status`.
    pub lockdown: &'static str,
    pub locked_down: &'static str,
    pub lockdown_not_saved: &'static str,
    pub no_opening_in_lockdown: &'static str,
    pub no_lockdown: &'static str,
    pub lockdown_failed: &'static str,
    pub link_exists: &'static str,
    pub permanent_link: &'static str,
    pub invalid_link_name: &'static str,
    /// `{line}` : le numéro de la ligne. `{}` : le nom de l'option.
    pub unreadable_line: &'static str,
    pub invalid_value: &'static str,
    pub second_server: &'static str,
    pub missing_option: &'static str,
    pub link_created: &'static str,
    pub kept: &'static str,
    pub replaced: &'static str,
    pub dropped: &'static str,
    pub encrypted: &'static str,
    pub members_only: &'static str,
    pub dns_domains: &'static str,
    pub never_run: &'static str,
    /// `{}` : le fichier importé.
    pub original_left: &'static str,
    pub delete_original: &'static str,
    pub original_deleted: &'static str,
    pub sensitive: &'static str,
    pub sensitive_accesses: &'static str,
    /// `{}` : les services sensibles.
    pub sensitive_added: &'static str,
    pub password_for_sensitive: &'static str,
    pub sensitive_too_long: &'static str,
    pub changed_while_waiting: &'static str,
    pub unknown_service: &'static str,
    pub permanent_service: &'static str,
    pub builtin_service: &'static str,
    pub service_in_use: &'static str,
    pub unknown_port: &'static str,
    pub nothing_left: &'static str,
    pub conflicts: &'static str,
    /// `{}` : l'interface.
    pub local_network: &'static str,
    /// `{}` : une des raisons qui suivent.
    pub address_disabled: &'static str,
    pub address_refused: &'static str,
    pub own_address: &'static str,
    pub own_device_address: &'static str,
    pub gateway: &'static str,
    pub wireguard_server: &'static str,
    pub dns_server: &'static str,
    pub unreadable_network: &'static str,
    pub names: &'static str,
    pub no_name: &'static str,
    /// `{}` : le nom refusé.
    pub name_refused: &'static str,
    pub unusable_name: &'static str,
    pub no_primary: &'static str,
    pub no_usable_address: &'static str,
    /// `{}` : le nom d'hôte.
    pub taken_by_this_pc: &'static str,
    pub taken_by_declared_host: &'static str,
    pub taken_by_own_device: &'static str,
    /// `{member}` et `{device}` : ce qui a déjà ce nom.
    pub taken_by_member: &'static str,
    pub taken_by_device: &'static str,
    /// `{}` : l'hôte déclaré dans NixOS.
    pub shares_address: &'static str,
    /// `{member}` et `{port}` : la question.
    pub check_yes: &'static str,
    pub check_no: &'static str,
    pub check_unknown: &'static str,
    pub check_limit: &'static str,
    pub check_tailscale_limit: &'static str,
    pub yes: &'static str,
    pub no: &'static str,
    pub unknown: &'static str,
    pub blocked_by_lockdown: &'static str,
    pub no_address: &'static str,
    pub link_stopped: &'static str,
    pub no_key: &'static str,
    /// `{}` : l'appareil.
    pub not_shared: &'static str,
    pub group_off: &'static str,
    pub opening_expired: &'static str,
    pub not_permitted: &'static str,
    pub not_listening: &'static str,
    pub listens_locally: &'static str,
    pub listens_elsewhere: &'static str,
    pub redirected: &'static str,
    pub check_failed: &'static str,
    /// `{}` : le groupe.
    pub declared_twice: &'static str,
    pub also_in_nixos: &'static str,
    pub export_header: &'static str,
    pub export_declared_twice: &'static str,
    /// `{}` : les services ou les adresses.
    pub export_sensitive: &'static str,
    pub export_unreachable: &'static str,
    pub export_without_key: &'static str,
    pub export_lost_services: &'static str,
    /// `{}` : les membres et leurs appareils.
    pub export_without_tailscale: &'static str,
    /// `{old}` : le lien importé, `{new}` : son nom dans NixOS.
    pub export_imported: &'static str,
    /// `{}` : le nom du secret.
    pub export_private_key: &'static str,
    pub export_preshared_key: &'static str,
    /// `{}` : ce qui a été demandé.
    pub unknown_shared: &'static str,
    pub ambiguous_shared: &'static str,
    /// `{}` : le membre et son appareil.
    pub attached_elsewhere: &'static str,
    /// `{}` : l'appareil du membre.
    pub other_attachment: &'static str,
    pub no_wireguard: &'static str,
    pub no_tailscale: &'static str,
    /// `{}` : le groupe.
    pub only_tailscale: &'static str,
    /// `{}` : le lien.
    pub can_carry_internet: &'static str,
    pub tunnel_only: &'static str,
    pub internet_during_tunnel: &'static str,
    pub full_tunnel: &'static str,
    pub tunnel_off: &'static str,
    pub tunnel_connecting: &'static str,
    pub tunnel_active: &'static str,
    pub tunnel_blocked: &'static str,
    pub tunnel_direct: &'static str,
    /// `{}` : les serveurs.
    pub tunnel_dns: &'static str,
    pub tunnel_system_dns: &'static str,
    pub tunnel_no_ipv6: &'static str,
    pub tunnel_lan: &'static str,
    pub tunnel_no_lan: &'static str,
    pub tunnel_in_lockdown: &'static str,
    pub no_tunnel_links: &'static str,
    pub away_links: &'static str,
    pub at_home: &'static str,
    pub away: &'static str,
    pub no_network: &'static str,
    pub running: &'static str,
    pub stopped: &'static str,
    pub full_tunnel_not_allowed: &'static str,
    pub relay_is_no_tunnel: &'static str,
    pub no_full_tunnel_here: &'static str,
    pub not_whole_internet: &'static str,
    pub link_not_started: &'static str,
    pub tunnel_failed: &'static str,
    pub no_tunnel: &'static str,
    pub tunnel_busy: &'static str,
    pub link_is_tunnel: &'static str,
    pub enter_code: &'static str,
    pub received_on_local_network: &'static str,
    pub relay_pending: &'static str,
    pub contacting_relay: &'static str,
    pub invitation_ready: &'static str,
    pub only_known: &'static str,
    pub relay_silent: &'static str,
    pub relay_silent_join: &'static str,
    pub waiting_for_inviter: &'static str,
    pub joined: &'static str,
    pub joined_relay: &'static str,
    pub can_invite: &'static str,
    pub invitation_gone: &'static str,
    pub only_known_pcs: &'static str,
    pub not_registered: &'static str,
    pub relay_full: &'static str,
    pub tampered: &'static str,
    pub unsafe_address: &'static str,
    pub cannot_add: &'static str,
    pub phone_sensitive: &'static str,
    pub phone_silent: &'static str,
    /// `{}` : le membre.
    pub phone_scan: &'static str,
    pub phone_too_small: &'static str,
    /// `{device}` : le nom du téléphone. `{group}` : son groupe.
    pub phone_added: &'static str,
    pub phone_secret: &'static str,
    pub phone_addresses: &'static str,
    pub phone_unknown_server: &'static str,
    pub phone_several_groups: &'static str,
    pub phone_file_added: &'static str,
    pub other_server: &'static str,
    pub own_config: &'static str,
    pub too_far: &'static str,
    pub address_taken: &'static str,
    pub device_exists: &'static str,
    pub no_relays: &'static str,
    pub may_invite: &'static str,
    pub invited: &'static str,
    pub joining: &'static str,
    pub joining_relay: &'static str,
    pub to_separate: &'static str,
    pub only_relay: &'static str,
    pub unreadable_invitation: &'static str,
    pub expired_invitation: &'static str,
    pub own_invitation: &'static str,
    pub no_invitation: &'static str,
    pub no_relay: &'static str,
    pub several_relays: &'static str,
    pub not_relay: &'static str,
    pub other_link: &'static str,
    pub relay_in_use: &'static str,
    pub leaves_relay: &'static str,
    pub shares: &'static str,
    pub no_shares: &'static str,
    /// `{}` : le nom, `{with}` et `{left}`.
    pub shared: &'static str,
    /// `{}` : le chemin, le nom ou le détail concerné.
    pub share_link: &'static str,
    pub share_by_name: &'static str,
    pub share_group: &'static str,
    pub share_with_whom: &'static str,
    pub share_unknown: &'static str,
    pub share_ambiguous: &'static str,
    pub share_ambiguous_own: &'static str,
    pub unknown_share: &'static str,
    pub several_shares: &'static str,
    pub share_as_root: &'static str,
    pub share_not_started: &'static str,
    pub share_has_no_sandbox: &'static str,
    pub share_no_file: &'static str,
    pub share_unreadable: &'static str,
    pub share_not_a_file: &'static str,
    pub share_strange_name: &'static str,
    pub share_too_wide: &'static str,
    /// `{found}` : ce qui le trahit.
    pub share_like_home: &'static str,
    pub share_page_alone: &'static str,
    pub share_hidden: &'static str,
    pub share_system: &'static str,
    pub nobody_to_share_with: &'static str,
    pub port_taken: &'static str,
    pub no_free_port: &'static str,
    pub too_many_shares: &'static str,
    pub shared_with_group: &'static str,
    pub share_failed: &'static str,
    /// Ce que seule l'interface affiche.
    pub tray: tray::text::Texts,
    pub tui: Texts,
}

const FRENCH: Messages = Messages {
    usage: "\
Utilisation :
  loquet                                              Ouvre l'interface dans le terminal
  loquet status [--json]                              Affiche les groupes et leur état
  loquet check <membre> [tcp|udp] <port> [--json]     Dit si le membre peut joindre ce port, et sinon pourquoi

  loquet open <groupe> [--member <membre>] [<autorisation>] [--for <durée> | --until-reboot]
  loquet extend <groupe> [--member <membre>] [<autorisation>] [--for <durée>]
  loquet close <groupe> [--member <membre>] [<autorisation>]

  loquet share <chemin> --with <membre, groupe, PC à toi ou mes-pc> [--for <durée>]
                                                      Sert un fichier ou un dossier en lecture seule,
                                                      2 h par défaut, et donne l'adresse à envoyer
  loquet share list [--json]                          Affiche les partages en cours et leurs adresses
  loquet share extend [<numéro ou nom>] [--for <durée>]
  loquet share stop [<numéro ou nom>]                 Inutile de préciser s'il n'y en a qu'un

  loquet lockdown                                     Coupe tous les groupes, même après un redémarrage
  loquet lockdown --lift                              Lève la coupure, demande le mot de passe

  loquet import <fichier> [--name <nom>]              Crée un lien depuis une config WireGuard
  loquet link list                                    Affiche les liens importés et ceux de NixOS
  loquet link remove <lien> [--force]                 Oublie un lien importé et sa clé

  loquet relay join [--member <membre>] [--group <groupe>] [--name <nom du lien>]
                                                      Demande le code reçu d'un relais ou d'un ami, et
                                                      accepte l'invitation
  loquet relay invite <membre> [--for <durée>] [--group <groupe>] [--relay <lien>]
                                                      Donne un code à usage unique, valable 24 h par
                                                      défaut. Demande le mot de passe
  loquet relay phone <membre> [--group <groupe>] [--relay <lien>]
                                                      Montre un QR code à lire avec l'application
                                                      WireGuard d'un téléphone. Vers un fichier ou un
                                                      autre programme, donne la config. Demande le mot
                                                      de passe
  loquet relay cancel <membre>                        Annule ce qui est en attente avec ce membre
  loquet relay list                                   Affiche les relais, leurs membres et les invitations

  loquet phone <membre> <fichier> [--group <groupe>] [--name <appareil>]
                                                      Montre un QR code qui ne mène qu'à ce PC, depuis
                                                      le fichier WireGuard qu'une box ou un serveur a
                                                      donné au téléphone. Demande le mot de passe

  loquet vpn on <lien>                                Fait passer tout Internet par ce lien, jusqu'à
                                                      « vpn off » ou au redémarrage. Demande le mot de
                                                      passe la première fois, pour un lien importé
  loquet vpn off
  loquet vpn [list] [--json]                          Affiche les liens qui peuvent le faire

  loquet group add <groupe>                           Crée un groupe, éteint
  loquet group rename <groupe> <nouveau nom>
  loquet group link <groupe> <lien>                   Inutile s'il n'y a qu'un lien
  loquet group remove <groupe>

  loquet member add <groupe> <membre>                 Demande le mot de passe
  loquet member remove <groupe> <membre>
  loquet member primary <membre> <appareil>           L'appareil auquel mène le nom du membre

  loquet device add <membre> <appareil> <adresse>...  Crée l'appareil ou complète ses adresses
  loquet device rename <membre> <appareil> <nouveau nom>
  loquet device remove <membre> <appareil> [<adresse>...]
  loquet device attach <membre> <appareil> <appareil partagé>
                                                      Associe un appareil partagé par Tailscale,
                                                      parmi ceux de « status »
  loquet device detach <membre> <appareil>            Retire son lien Tailscale
  loquet device prefer <membre> <appareil> wireguard|tailscale
                                                      Le lien auquel mène le nom de l'appareil

  loquet permission add <groupe> [--member <membre>] in|out <cible>
  loquet permission remove <groupe> [--member <membre>] in|out <cible>

  loquet service list                                 Affiche le catalogue
  loquet service add <service> tcp|udp <port>...      Crée le service ou complète ses ports
  loquet service remove <service> [tcp|udp <port>...]
  loquet service mark <service>                       Le traite comme un accès sensible
  loquet service unmark <service>                     Demande le mot de passe

  loquet export-nix <groupe>                          Écrit le code NixOS qui le rend permanent
  loquet --version

<durée> : 30min, 2h, 1h30... 2 h par défaut. Un groupe permanent fermé se rouvre sans limite.
          « extend » ajoute 30 min par défaut à une ouverture en cours.
<autorisation> : une seule des autorisations, écrite comme dans « permission add ».
<cible> : tcp|udp <port>, ou le nom d'un service.
<port> : un port (80) ou une plage (3000-3999). « --except <port ou service> » en retire
des ports, dans « permission » et « service add ».
Un accès sensible, comme SSH, demande le mot de passe à chaque ouverture et prolongation,
pour 8 h au maximum.
in : ce que les membres peuvent joindre sur ce PC. out : ce que ce PC peut joindre
chez eux. Tout est permis en sortie jusqu'au premier port « out » du groupe, et
« permission add <groupe> out all » rétablit cela.
Un membre et un appareil se joignent aussi par leur nom (http://<appareil>:3000), sans
accent, espace ni majuscule : « status » l'affiche.
check : TCP par défaut. Rend 0 pour oui, 1 pour non, 2 sans réponse.",
    no_groups: "Aucun groupe.",
    no_links: "Aucun lien.",
    relay: "relais",
    own_devices: "Mes PC (toujours ouvert)",
    shared_devices: "Appareils partagés par Tailscale, encore à aucun membre",
    not_on_tailscale: "absent de Tailscale",
    permanent: "permanent",
    members: "Membres",
    incoming: "Entrant",
    outgoing: "Sortant",
    everything: "tout",
    nothing: "rien",
    unknown_command: "Commande inconnue : ",
    unexpected_argument: "Argument inattendu : ",
    not_allowed: "Ce compte n'a pas le droit d'utiliser Loquet. \
Ajoute-le à services.loquet.users dans la config NixOS, puis reconnecte-toi.",
    service_unavailable: "Loquet ne répond pas. Vérifie que services.loquet.enable est actif, \
puis regarde « systemctl status loquetd.socket loquetd.service »",
    version_mismatch: "loquet et loquetd ne se comprennent pas. \
Si Loquet vient d'être mis à jour, réessaie dans une minute.",
    off: "éteint",
    no_devices: "aucun appareil",
    missing_argument: "Il manque un argument.",
    invalid_address: "Adresse IP invalide : ",
    invalid_port: "Port invalide : ",
    permanent_group: "Le groupe « {} » est déclaré dans la config NixOS : \
modifie services.loquet.groups, puis reconstruis le système.",
    permanent_member: "Le membre « {} » est déclaré dans la config NixOS : \
modifie services.loquet.groups, puis reconstruis le système.",
    unknown_group: "Aucun groupe « {} ».",
    group_exists: "Le groupe « {} » existe déjà.",
    unknown_member: "Aucun membre « {} ».",
    already_member: "« {} » est déjà membre de ce groupe.",
    not_member: "« {} » n'est pas membre de ce groupe.",
    unknown_device: "Ce membre n'a pas d'appareil « {} ».",
    unknown_address: "Cet appareil n'a pas l'adresse {}.",
    unknown_permission: "Cette autorisation n'existe pas.",
    invalid_name: "Nom refusé : « {} ». Il faut 1 à 63 caractères, \
sans « - » au début ni espace au début ou à la fin.",
    not_authorized: "Mot de passe non donné ou refusé. Rien n'a changé.",
    group_replaced: "Le groupe « {} » a été remplacé pendant l'attente. Rien n'a changé.",
    busy: "Trop de demandes attendent déjà un mot de passe. Réponds-y ou annule-les.",
    save_failed: "Impossible d'enregistrer le changement : {}",
    delete_config: "Pense à supprimer la config de « {} » sur le serveur WireGuard.",
    stop_sharing: "« {} » n'a plus accès à ce PC. Si tu l'as partagé avec ce membre dans Tailscale, \
arrête aussi ce partage.",
    still_in: " Ce membre est encore dans : {}.",
    invalid_duration: "Durée invalide : ",
    unknown_link: "Aucun lien « {} », ni importé ni dans services.loquet.links.",
    no_link: "Loquet ne sait pas par quel lien joindre les membres de « {} ». \
Choisis-le avec « loquet group link <groupe> <lien> », parmi les liens importés et ceux de services.loquet.links.",
    always_open: "Le groupe permanent « {} » est déjà ouvert, sans limite de durée.",
    wider_opening: "Cet accès fait partie d'une ouverture plus large, que « loquet status » affiche. \
Ferme-la en entier. Rien n'a changé.",
    filter_failed: "Le pare-feu a refusé le changement : {}. Rien n'a changé.",
    closed: "fermé",
    open: "ouvert",
    partly_open: "ouvert en partie",
    openings: "Ouvertures",
    whole_group: "tous les membres",
    until_reboot: "jusqu'au redémarrage",
    time_left: "encore {}",
    day: "j",
    not_open: "Il n'y a rien à prolonger : cette ouverture n'est pas en cours. Elle a pu expirer, \
être fermée, remplacée ou déjà prolongée. Rien n'a changé.",
    no_end: "Cette ouverture dure déjà jusqu'au redémarrage.",
    ending_soon: "Un accès va se fermer",
    extend_button: "Prolonger de 30 min",
    not_extended: "Accès non prolongé",
    lockdown: "COUPURE D'URGENCE : tous les accès des groupes sont coupés.
Pour la lever : loquet lockdown --lift",
    locked_down: "Tous les accès des groupes sont coupés, même après un redémarrage.
Pour lever la coupure : loquet lockdown --lift",
    lockdown_not_saved: "Tout est coupé, mais la coupure ne tiendra pas après un redémarrage : \
elle n'a pas pu être enregistrée ({}). Règle ce problème, puis relance « loquet lockdown ».",
    no_opening_in_lockdown: "Coupure d'urgence en cours : rien ne peut être ouvert. \
Lève-la d'abord avec « loquet lockdown --lift ».",
    no_lockdown: "Aucune coupure d'urgence n'est en cours.",
    lockdown_failed: "LA COUPURE A ÉCHOUÉ, des accès sont peut-être encore ouverts : {}. \
Pour tout arrêter, débranche le réseau ou lance « sudo systemctl stop 'loquet-*link*' tailscaled ».",
    link_exists: "Le lien « {} » existe déjà. Choisis un autre nom, \
« --name <nom> » en ligne de commande, ou retire d'abord ce lien.",
    permanent_link: "Le lien « {} » est déclaré dans la config NixOS : \
modifie services.loquet.links, puis reconstruis le système.",
    invalid_link_name: "« {} » ne peut pas être le nom d'un lien : il faut 1 à 12 lettres sans accent, \
chiffres, « - » ou « _ ». Choisis-en un, \
« --name <nom> » en ligne de commande. Rien n'a été importé.",
    unreadable_line: "Ligne {line} illisible. Rien n'a été importé.",
    invalid_value: "Ligne {line} : {} est incorrect ou en double. Rien n'a été importé.",
    second_server: "Ligne {line} : un deuxième serveur. Un lien n'en a qu'un. Rien n'a été importé.",
    missing_option: "Ce fichier ne contient pas {}. Rien n'a été importé.",
    link_created: "Lien « {} » créé. Il démarre quand un groupe qui l'utilise est ouvert.",
    kept: "Gardé",
    replaced: "Remplacé",
    dropped: "Retiré",
    encrypted: "chiffrée pour cette machine",
    members_only: "seulement les adresses des membres",
    dns_domains: "seules les adresses de serveurs sont gardées",
    never_run: "commande jamais exécutée",
    original_left: "{} contient toujours la clé en clair.",
    delete_original: "{} contient encore la clé en clair. Le supprimer ? [o/N]",
    original_deleted: "Fichier supprimé.",
    sensitive: "sensible",
    sensitive_accesses: "Accès sensibles",
    sensitive_added: "Attention, accès sensible : {}. \
L'ouvrir demande le mot de passe, pour 8 h au maximum.",
    password_for_sensitive: "Attention, accès sensible : {}. Ton mot de passe est nécessaire.",
    sensitive_too_long: "Accès sensible : {}. Il ne s'ouvre que pour 8 h au maximum, \
prolongations comprises, et l'ouverture demandée ou en cours dure plus longtemps. Rien n'a changé.",
    changed_while_waiting: "Pendant l'attente du mot de passe, un autre changement a élargi \
ce que cette demande ouvre. Rien n'a changé : vérifie « loquet status », puis recommence.",
    unknown_service: "Aucun service « {} ». « loquet service list » affiche le catalogue.",
    permanent_service: "Le service « {} » est déclaré dans la config NixOS : \
modifie services.loquet.services, puis reconstruis le système.",
    builtin_service: "Le service « {} » est fourni avec Loquet. Crée le tien sous un autre nom, \
ou remplace-le dans services.loquet.services.",
    service_in_use: "Ce service est encore autorisé dans : {}. Retire d'abord ces autorisations.",
    unknown_port: "Ce service n'a pas exactement {}. « loquet service list » affiche ses ports.",
    nothing_left: "Les exclusions ne laissent aucun port.",
    conflicts: "Conflits d'adresses",
    local_network: "existe aussi sur le réseau local ({}). \
Quand l'accès est ouvert, le lien l'emporte pour cette seule adresse.",
    address_disabled: "désactivée tant que le conflit dure : {}.",
    address_refused: "Adresse refusée : {}. Rien n'a changé.",
    own_device_address: "c'est l'adresse d'un appareil de Mes PC, déclaré dans la config NixOS",
    own_address: "c'est une adresse de ce PC, ou une adresse spéciale",
    gateway: "c'est l'adresse de la box ou d'une autre passerelle",
    wireguard_server: "c'est l'adresse d'un serveur WireGuard dont ce lien a besoin pour marcher",
    dns_server: "c'est l'adresse du serveur DNS du réseau local",
    unreadable_network: "Loquet n'a pas pu lire l'état du réseau de ce PC",
    names: "Noms simples, sur ce PC seulement",
    no_name: "sans nom",
    name_refused: "Nom refusé : « {} ». Il doit aussi servir de nom simple sur ce PC : {}. Rien n'a changé.",
    unusable_name: "il faut au moins une lettre, seulement des lettres latines, 63 caractères au maximum, \
et rien qui se lise comme une adresse",
    no_primary: "choisis l'appareil principal avec « loquet member primary <membre> <appareil> », \
ou primaryDevice dans la config NixOS",
    no_usable_address: "aucune adresse utilisable",
    taken_by_this_pc: "« {} » désigne déjà ce PC",
    taken_by_declared_host: "« {} » est déjà un hôte déclaré dans la config NixOS (networking.hosts)",
    taken_by_own_device: "« {} » est déjà un appareil de Mes PC",
    taken_by_member: "« {} » est déjà le nom du membre « {member} »",
    taken_by_device: "« {} » est déjà le nom de l'appareil « {device} » de « {member} »",
    shares_address: "peut aussi mener aux autres adresses de « {} », déclaré dans la config NixOS \
avec la même adresse",
    check_yes: "Oui : {member} peut joindre {port} sur ce PC.",
    check_no: "Non : {member} ne peut pas joindre {port} sur ce PC.",
    check_unknown: "Impossible à dire : {member} a l'autorisation de joindre {port} sur ce PC.",
    check_limit: "Ce test ne voit pas les blocages sur la machine du membre.",
    check_tailscale_limit: "Il ne voit pas non plus les règles du compte Tailscale, qui empêche par défaut \
un appareil partagé avec toi de se connecter à ce PC, sauf si tu partages aussi ce PC avec ce membre.",
    yes: "oui",
    no: "non",
    unknown: "impossible à dire",
    blocked_by_lockdown: "La coupure d'urgence est en cours. Pour la lever : loquet lockdown --lift",
    no_address: "Dans le groupe « {} », ce membre n'a aucune adresse que le lien peut joindre. \
Ajoute-la avec « loquet device add ».",
    link_stopped: "Le lien « {} » est arrêté. « systemctl status 'loquet-*link*' » dit pourquoi.",
    no_key: "Le lien « {} » passe par un relais, et rien ne dit à quelle clé mène cette adresse. \
Invite-le avec « loquet relay invite », ou déclare l'appareil avec sa publicKey dans la config NixOS.",
    not_shared: "Tailscale ne montre pas l'appareil associé à « {} ». Son partage a pu être retiré, \
ou Tailscale est arrêté sur ce PC.",
    group_off: "Le groupe « {} » est éteint, ou ouvert sans cet accès. Ouvre-le avec « loquet open ».",
    opening_expired: "L'ouverture du groupe « {} » a expiré. Rouvre-le avec « loquet open ».",
    not_permitted: "Aucune autorisation d'un groupe ouvert ne donne ce port. \
Ajoute-la avec « loquet permission add ».",
    not_listening: "L'accès est autorisé, mais aucun service n'écoute sur ce port.",
    listens_locally: "L'accès est autorisé, mais le service n'écoute que sur ce PC ({}).",
    listens_elsewhere: "L'accès est autorisé, mais le service n'écoute que sur {}, \
pas sur l'adresse du lien.",
    redirected: "Ce PC envoie ce port ailleurs, sans doute vers un conteneur Docker, \
et Loquet ne voit pas si quelque chose y répond.",
    check_failed: "Le test n'a pas pu être fait : {}",
    declared_twice: "La config NixOS déclare aussi un groupe « {} », qui resterait ouvert. \
Supprime d'abord celui de Loquet avec « loquet group remove <groupe> », puis recommence. \
Rien n'a changé.",
    also_in_nixos: "Aussi déclaré dans la config NixOS, qui le garde actif. \
Pour ne garder que celui de NixOS : « loquet group remove <groupe> ».",
    export_header: "Groupe « {} » de Loquet. Importe ce fichier dans ta config NixOS et reconstruis \
le système : le groupe devient permanent, actif dès le démarrage. Supprime ensuite celui de Loquet \
avec « loquet group remove <groupe> ».",
    export_declared_twice: "Attention, la config NixOS déclare déjà un groupe « {} ». S'il vient \
de ce code, il ne reste qu'à supprimer celui de Loquet avec « loquet group remove <groupe> ». \
Sinon, n'importe pas ce code sans renommer l'un des deux : leurs autorisations s'additionneraient.",
    export_sensitive: "Attention, accès sensible : {}. Dans NixOS, il devient permanent : \
ouvert dès le démarrage, sans mot de passe ni limite de durée.",
    export_unreachable: "Adresses retirées, car ce PC n'a pas d'adresse de la même famille, \
IPv4 ou IPv6, sur le lien : {}.",
    export_without_key: "Adresses retirées, car le lien passe par un relais et rien ne dit à quelle \
clé elles mènent : {}.",
    export_lost_services: "Services retirés, car ils n'existent plus : {}.",
    export_without_tailscale: "Lien Tailscale retiré, car un groupe déclaré dans NixOS n'est joignable que \
par WireGuard : {}.",
    export_imported: "Le lien importé « {old} » s'appelle « {new} » dans ce code, et sa clé reste à \
fournir. Une fois le système reconstruit, retire l'ancien, car une clé ne peut pas servir à deux \
liens à la fois : « loquet group link <groupe> {new} » pour les autres groupes qui l'utilisent, \
puis « loquet link remove {old} ».",
    export_private_key: "À fournir : Loquet n'exporte jamais la clé privée. Mets la valeur de \
PrivateKey, dans la config WireGuard d'origine, dans un fichier secret hors du Nix store, puis donne \
ici son chemin. Avec agenix, « age.secrets.{}.file = ./{}.age; » crée celui-ci.",
    export_preshared_key: "À fournir de la même façon : la valeur de PresharedKey. Avec agenix, \
« age.secrets.{}.file = ./{}.age; ».",
    unknown_shared: "Aucun appareil d'un autre compte Tailscale ne correspond à « {} ». \
« loquet status » affiche ceux qui sont partagés avec toi.",
    ambiguous_shared: "Plusieurs appareils partagés correspondent à « {} ». Désigne le bon par son adresse, \
que « loquet status » affiche.",
    attached_elsewhere: "Cet appareil partagé est déjà associé : {}. \
Retire-le d'abord avec « loquet device detach ».",
    other_attachment: "« {} » est déjà associé à un autre appareil Tailscale. \
Retire-le d'abord avec « loquet device detach ».",
    no_wireguard: "« {} » n'a pas d'adresse WireGuard. Rien n'a changé.",
    no_tailscale: "« {} » n'est associé à aucun appareil Tailscale. Rien n'a changé.",
    only_tailscale: "Le groupe « {} » n'est joignable que par Tailscale, et un groupe déclaré dans NixOS \
ne l'est que par WireGuard. Il ne peut pas être exporté.",
    can_carry_internet: "Pour y faire passer tout Internet : loquet vpn on {}\nLa première fois, ton mot de passe est demandé.",
    tunnel_only: "pour le tunnel complet seulement",
    internet_during_tunnel: ", et tout Internet pendant le tunnel complet",
    full_tunnel: "Tunnel complet",
    tunnel_off: "éteint",
    tunnel_connecting: "en attente : le serveur n'a pas encore répondu, Internet est bloqué",
    tunnel_active: "actif : tout Internet passe par ce lien",
    tunnel_blocked: "tombé : Internet est bloqué jusqu'à son retour",
    tunnel_direct: "tombé : Internet passe en direct jusqu'à son retour",
    tunnel_dns: "DNS : {}, par le tunnel",
    tunnel_system_dns: "DNS : aucun n'est déclaré pour ce lien. Ce PC garde le sien, joint par le tunnel : \
celui d'une box peut ne plus répondre.",
    tunnel_no_ipv6: "IPv6 : bloquée vers Internet, car le tunnel n'en a pas",
    tunnel_lan: "Réseau local : joignable",
    tunnel_no_lan: "Réseau local : injoignable",
    tunnel_in_lockdown: "La coupure d'urgence n'y touche pas : il ne laisse entrer personne. Pour l'arrêter : loquet vpn off",
    no_tunnel_links: "Aucun lien ne peut servir de tunnel complet. Importe une config WireGuard qui fait passer tout \
Internet, ou active fullTunnel.allow dans services.loquet.links.",
    away_links: "Liens démarrés loin d'un réseau connu",
    at_home: "sur le réseau connu",
    away: "ailleurs",
    no_network: "réseau pas encore reconnu",
    running: "en marche",
    stopped: "arrêté",
    full_tunnel_not_allowed: "Le lien « {} » est déclaré dans la config NixOS sans tunnel complet : active \
services.loquet.links.<lien>.fullTunnel.allow, puis reconstruis le système.",
    relay_is_no_tunnel: "« {} » passe par un relais, qui ne transmet que d'un PC à l'autre : il ne peut pas servir de tunnel complet. Rien n'a changé.",
    no_full_tunnel_here: "Le tunnel complet ne marche pour l'instant que sous NixOS. Rien n'a changé.",
    not_whole_internet: "Le lien « {} » ne peut pas servir de tunnel complet : sa config ne fait pas passer tout Internet \
(AllowedIPs = 0.0.0.0/0), ou elle a été importée avant que Loquet ne le retienne. Dans ce cas, retire-le \
avec « loquet link remove » et importe-la à nouveau.",
    link_not_started: "Le lien « {} » n'a pas démarré. « systemctl status 'loquet-*link*' » dit pourquoi. \
Rien n'a changé.",
    tunnel_failed: "Le tunnel complet n'a pas pu être changé : {}. Rien n'a changé.",
    no_tunnel: "Aucun tunnel complet n'est en cours.",
    tunnel_busy: "Un changement du tunnel complet est déjà en cours. Réessaie dans un instant.",
    link_is_tunnel: "Tout Internet passe en ce moment par « {} ». Arrête d'abord le tunnel complet avec « loquet vpn off ».",
    enter_code: "Code de l'invitation :",
    received_on_local_network: "elle existe aussi sur le réseau local de ce PC",
    relay_pending: "Le relais doit encore oublier des PC retirés : {}. Réessaie quand il répondra, \
ou ajoute « --force » en ligne de commande s'il n'existe plus.",
    contacting_relay: "Le relais est contacté...",
    invitation_ready: "Donne ce code à « {} », et à personne d'autre : il ne sert qu'une fois. De son côté : loquet relay join, puis ce code.\nRien ne lui est ouvert. Ce PC l'ajoutera de lui-même quand il aura répondu.",
    only_known: "Tu n'administres pas ce relais : ce code ne marche que pour quelqu'un qui y est déjà.",
    relay_silent: "Le relais ne répond pas. L'invitation est annulée : réessaie plus tard.",
    relay_silent_join: "Le relais n'a pas encore répondu. Loquet continue d'essayer : « loquet relay list » dit où il en est.",
    waiting_for_inviter: "Le relais a l'invitation, mais le PC de l'autre côté ne répond pas, sans doute éteint. Tout se terminera seul quand il sera allumé : « loquet relay list » dit où cela en est.",
    joined: "« {} » est maintenant un membre. Rien ne lui est ouvert : choisis ce qu'il peut joindre avec « loquet permission add ».",
    joined_relay: "Ce PC est sur le relais, par le lien « {} ».",
    can_invite: "Tu peux inviter quelqu'un avec « loquet relay invite <membre> ».",
    invitation_gone: "Cette invitation ne vaut plus rien : elle a expiré, été annulée ou refusée, ou déjà servi. Demandes-en une autre.",
    only_known_pcs: "Cette invitation ne marche que pour un PC déjà sur ce relais. Demande une invitation à la personne qui l'administre.",
    not_registered: "Le relais ne connaît plus ce PC. Demande une nouvelle invitation à la personne qui l'administre.",
    relay_full: "Le relais a trop de PC ou d'invitations en attente.",
    tampered: "La réponse reçue n'a pas été écrite avec ce code, ou une clé a été changée en chemin. Rien n'a été ajouté, et cette invitation ne vaut plus rien.",
    unsafe_address: "L'adresse donnée par le relais ou par l'autre PC sert déjà ici, ou ne peut pas servir. Rien n'a été ajouté.",
    cannot_add: "Le groupe ou le lien de cette invitation a changé entre-temps. Rien n'a été ajouté.",
    phone_sensitive: "Ce groupe ouvre en ce moment un accès sensible, comme SSH. Ferme-le, puis recommence. Rien n'a été ajouté.",
    phone_silent: "Le relais ne répond pas, ou il est trop ancien pour les téléphones : mets-le à jour. Rien n'a été ajouté.",
    phone_scan: "Pour {} : dans l'application WireGuard, « + », puis « Scanner un QR code ».\nCe code contient sa clé : ne le montre à personne d'autre. Entrée pour l'effacer.",
    phone_too_small: "Agrandis cette fenêtre, ou réduis ses caractères, pour voir le QR code.\nIl faut {columns} colonnes et {rows} lignes. Entrée pour abandonner.",
    phone_added: "« {} » est ajouté, avec les mêmes accès que les autres appareils de ce membre. Le code n'est gardé nulle part : s'il n'a pas été lu, retire-le avec « loquet device remove <membre> {} », puis recommence.",
    phone_secret: "Cette config contient sa clé : ne la donne qu'à cette personne, puis efface-la.",
    phone_addresses: "Ce fichier doit donner une seule adresse IPv4 au téléphone : l'application n'en accepte pas d'autre. Rien n'a été ajouté.",
    phone_unknown_server: "Aucun de tes liens ne mène au serveur de ce fichier. Importe d'abord la config de ce PC sur la même box ou le même serveur. Rien n'a été ajouté.",
    phone_several_groups: "Plusieurs groupes passent par ce lien : {}. Choisis-en un avec « --group <groupe> ». Rien n'a été ajouté.",
    phone_file_added: "« {} » est ajouté, avec les mêmes accès que les autres appareils de ce membre. Rien de nouveau n'est ouvert. Si le QR code n'a pas été lu, garde ce fichier et recommence.",
    other_server: "Ce fichier n'est pas pour le serveur du lien « {} ». Prends celui que la même box, ou le même serveur, a donné au téléphone. Rien n'a changé.",
    own_config: "Ce fichier est celui de ce PC, sur le lien « {} ». Il en faut un autre, créé pour le téléphone sur ta box ou ton serveur. Rien n'a changé.",
    too_far: "Le téléphone a l'adresse {}, trop différente de celle de ce PC : l'application refuserait. Il faut deux adresses privées avec les deux mêmes premiers nombres, comme 10.0.0.2 et 10.0.0.3. Rien n'a changé.",
    address_taken: "Un autre appareil a déjà cette adresse : {}. Rien n'a changé.",
    device_exists: "Ce membre a déjà un appareil « {} », à une autre adresse. Choisis un autre nom. Rien n'a changé.",
    no_relays: "Aucun relais. « loquet relay join » en rejoint un.",
    may_invite: "tu l'administres",
    invited: "{}: invité, pas encore de réponse (reste {hours} h)",
    joining: "{}: t'a invité, en attente de son PC",
    joining_relay: "en attente du relais",
    to_separate: "PC retirés que le relais doit encore oublier : {}",
    only_relay: "Le groupe « {} » est joint par un relais rejoint avec une invitation. La clé de ce lien ne quitte jamais ce PC : le groupe ne peut pas être exporté.",
    unreadable_invitation: "Ce n'est pas un code d'invitation, ou il en manque un morceau. Il commence par « loquet1- ».",
    expired_invitation: "Cette invitation a expiré. Demandes-en une autre.",
    own_invitation: "Cette invitation vient de ce PC : elle est pour quelqu'un d'autre.",
    no_invitation: "Aucune invitation en attente avec « {} ».",
    no_relay: "Ce PC n'est sur aucun relais. Rejoins-en un avec « loquet relay join ».",
    several_relays: "Ce PC est sur plusieurs relais. Choisis-en un avec « --relay <lien> », parmi ceux de « loquet relay list ».",
    not_relay: "« {} » n'est pas le lien d'un relais rejoint par une invitation. « loquet relay list » les affiche.",
    other_link: "Le groupe « {} » est joint par un autre lien. Choisis-en un autre avec « --group <groupe> ». Rien n'a changé.",
    relay_in_use: "Ces membres sont encore joints par ce relais : {}. Retire-les d'abord, pour que le relais les oublie aussi.",
    leaves_relay: "« {} » sera aussi retiré du relais, dès qu'il répond.",
    shares: "Partages",
    no_shares: "Aucun partage en cours.",
    shared: "« {} » est partagé avec {with}, {left} :",
    share_link: "C'était un lien vers {} : c'est ce chemin-là qui est partagé.",
    share_by_name: "si ce PC est connu là-bas sous ce nom",
    share_group: "le groupe {}",
    share_with_whom: "Dis avec qui partager : « --with », puis un membre, un groupe, un de tes PC ou mes-pc.",
    share_unknown: "Aucun membre, groupe ni PC à toi « {} ». Pour tous tes PC : « --with mes-pc ».",
    share_ambiguous: "« {} » est à la fois un membre et un groupe. Choisis avec « --member » ou « --group », à la place de « --with ».",
    share_ambiguous_own: "« {} » est à la fois un de tes PC et un membre ou un groupe. Pour ce dernier : « --member » ou « --group », à la place de « --with ». Pour tous tes PC : « --with mes-pc ».",
    unknown_share: "Aucun partage « {} ». « loquet share list » les affiche.",
    several_shares: "Plusieurs partages correspondent. Donne le numéro d'un seul :",
    share_as_root: "Un partage ne se fait jamais en root. Lance cette commande avec ton compte.",
    share_not_started: "Le partage n'a pas démarré. Il faut une session ouverte avec ton compte. ({})",
    share_has_no_sandbox: "Ce système interdit le bac à sable qui isole un partage du reste de tes fichiers \
(kernel.apparmor_restrict_unprivileged_userns, comme Ubuntu) : loquet share n'y marche pas. Rien n'a changé.",
    share_no_file: "Il n'y a rien ici : {}",
    share_unreadable: "Ton compte ne peut pas lire : {}",
    share_not_a_file: "Ce n'est ni un fichier, ni un dossier : {}",
    share_strange_name: "Le nom de ce fichier n'est pas lisible par un navigateur. Renomme-le : {}",
    share_too_wide: "Loquet ne partage ni la racine, ni un dossier personnel entier : il contient des clés et des mots de passe. Partage un dossier plus précis que {}",
    share_like_home: "Ce dossier contient « {found} » : il ressemble à un dossier personnel entier, avec des clés et des mots de passe. Partage un dossier plus précis que {}",
    share_page_alone: "Seule cette page est partagée, sans ses images ni ses styles s'ils sont dans d'autres fichiers. Pour les donner aussi, partage son dossier.",
    share_hidden: "Loquet ne partage rien de caché : ces fichiers contiennent souvent des clés ou des mots de passe. Copie ailleurs ce que tu veux partager. {}",
    share_system: "Loquet ne partage pas les dossiers du système, qui peuvent contenir des secrets. Copie ailleurs ce que tu veux partager. {}",
    nobody_to_share_with: "Personne ne pourrait joindre ce partage : aucun de leurs appareils n'a d'adresse en ce moment.",
    port_taken: "Le port {} sert déjà, ou donne un accès sensible.",
    no_free_port: "Tous les ports de 8000 à 8999 servent déjà.",
    too_many_shares: "Il y a déjà trop de partages. Arrêtes-en un avec « loquet share stop ».",
    shared_with_group: "Un partage est en cours avec tout le groupe « {} ». Arrête-le d'abord avec « loquet share stop ». Rien n'a changé.",
    share_failed: "Le partage n'a pas démarré : {}",
    tray: tray::text::FRENCH,
    tui: text::FRENCH,
};

const ENGLISH: Messages = Messages {
    usage: "\
Usage:
  loquet                                            Open the interface in the terminal
  loquet status [--json]                            Show the groups and their state
  loquet check <member> [tcp|udp] <port> [--json]   Tell whether the member can reach this port, and if not why

  loquet open <group> [--member <member>] [<permission>] [--for <duration> | --until-reboot]
  loquet extend <group> [--member <member>] [<permission>] [--for <duration>]
  loquet close <group> [--member <member>] [<permission>]

  loquet share <path> --with <member, group, PC of yours or own-devices> [--for <duration>]
                                                      Serves a file or a folder read-only, for 2 h by
                                                      default, and gives the address to send
  loquet share list [--json]                          Shows the current shares and their addresses
  loquet share extend [<number or name>] [--for <duration>]
  loquet share stop [<number or name>]                No need to say which one if there is only one

  loquet lockdown                                   Cut all groups, even after a reboot
  loquet lockdown --lift                            Lift the lockdown, asks for the password

  loquet import <file> [--name <name>]              Create a link from a WireGuard config
  loquet link list                                  Show the imported links and those of NixOS
  loquet link remove <link> [--force]               Forget an imported link and its key

  loquet relay join [--member <member>] [--group <group>] [--name <link name>]
                                                    Ask for the code received from a relay or a
                                                    friend, and accept the invitation
  loquet relay invite <member> [--for <duration>] [--group <group>] [--relay <link>]
                                                    Give a code that works once, for 24 h by default.
                                                    Asks for the password
  loquet relay phone <member> [--group <group>] [--relay <link>]
                                                    Show a QR code to scan with the WireGuard app
                                                    of a phone. To a file or another program, give
                                                    the config. Asks for the password
  loquet relay cancel <member>                      Cancel what is pending with this member
  loquet relay list                                 Show the relays, their members and invitations

  loquet phone <member> <file> [--group <group>] [--name <device>]
                                                    Show a QR code that leads to this PC only, from
                                                    the WireGuard file that a router or server gave
                                                    the phone. Asks for the password

  loquet vpn on <link>                              Send all Internet traffic through this link,
                                                    until \"vpn off\" or a reboot. Asks for the
                                                    password the first time, for an imported link
  loquet vpn off
  loquet vpn [list] [--json]                        Show the links that can do it

  loquet group add <group>                          Create a group, turned off
  loquet group rename <group> <new name>
  loquet group link <group> <link>                  Not needed with a single link
  loquet group remove <group>

  loquet member add <group> <member>                Asks for the password
  loquet member remove <group> <member>
  loquet member primary <member> <device>           The device the member's name leads to

  loquet device add <member> <device> <address>...  Create the device or add addresses
  loquet device rename <member> <device> <new name>
  loquet device remove <member> <device> [<address>...]
  loquet device attach <member> <device> <shared device>
                                                    Attach a device shared through Tailscale,
                                                    among those in \"status\"
  loquet device detach <member> <device>            Remove its Tailscale link
  loquet device prefer <member> <device> wireguard|tailscale
                                                    The link the device's name leads to

  loquet permission add <group> [--member <member>] in|out <target>
  loquet permission remove <group> [--member <member>] in|out <target>

  loquet service list                               Show the catalog
  loquet service add <service> tcp|udp <port>...    Create the service or add ports
  loquet service remove <service> [tcp|udp <port>...]
  loquet service mark <service>                     Treat it as a sensitive access
  loquet service unmark <service>                   Asks for the password

  loquet export-nix <group>                         Write the NixOS code that makes it permanent
  loquet --version

<duration>: 30min, 2h, 1h30... 2 h by default. A closed permanent group reopens with no limit.
            \"extend\" adds 30 min by default to an opening in progress.
<permission>: a single one of the permissions, written as in \"permission add\".
<target>: tcp|udp <port>, or the name of a service.
<port>: one port (80) or a range (3000-3999). \"--except <port or service>\" takes ports out
of it, in \"permission\" and \"service add\".
A sensitive access, such as SSH, asks for the password at each opening and extension,
for 8 h at most.
in: what members can reach on this PC. out: what this PC can reach on their devices.
Everything is allowed out until the group gets its first \"out\" port, and
\"permission add <group> out all\" restores that.
A member and a device can also be reached by name (http://<device>:3000), with no accent,
space or capital: \"status\" shows it.
check: TCP by default. Returns 0 for yes, 1 for no, 2 without an answer.",
    no_groups: "No groups.",
    no_links: "No links.",
    relay: "relay",
    own_devices: "Own devices (always open)",
    shared_devices: "Devices shared through Tailscale, not attached to a member yet",
    not_on_tailscale: "missing from Tailscale",
    permanent: "permanent",
    members: "Members",
    incoming: "Incoming",
    outgoing: "Outgoing",
    everything: "everything",
    nothing: "nothing",
    unknown_command: "Unknown command: ",
    unexpected_argument: "Unexpected argument: ",
    not_allowed: "This account is not allowed to use Loquet. \
Add it to services.loquet.users in the NixOS config, then log in again.",
    service_unavailable: "Loquet is not responding. Check that services.loquet.enable is on, \
then look at \"systemctl status loquetd.socket loquetd.service\"",
    version_mismatch: "loquet and loquetd do not understand each other. \
If Loquet was just updated, try again in a minute.",
    off: "off",
    no_devices: "no devices",
    missing_argument: "An argument is missing.",
    invalid_address: "Invalid IP address: ",
    invalid_port: "Invalid port: ",
    permanent_group: "The group \"{}\" is declared in the NixOS config: \
edit services.loquet.groups, then rebuild the system.",
    permanent_member: "The member \"{}\" is declared in the NixOS config: \
edit services.loquet.groups, then rebuild the system.",
    unknown_group: "No group \"{}\".",
    group_exists: "The group \"{}\" already exists.",
    unknown_member: "No member \"{}\".",
    already_member: "\"{}\" is already a member of this group.",
    not_member: "\"{}\" is not a member of this group.",
    unknown_device: "This member has no device \"{}\".",
    unknown_address: "This device does not have the address {}.",
    unknown_permission: "This permission does not exist.",
    invalid_name: "Name refused: \"{}\". It takes 1 to 63 characters, \
with no leading \"-\" and no leading or trailing space.",
    not_authorized: "Password not given or refused. Nothing changed.",
    group_replaced: "The group \"{}\" was replaced while waiting. Nothing changed.",
    busy: "Too many requests are already waiting for a password. Answer or cancel them.",
    save_failed: "Could not save the change: {}",
    delete_config: "Remember to delete the config of \"{}\" on the WireGuard server.",
    stop_sharing: "\"{}\" can no longer reach this PC. If you shared it with this member in Tailscale, \
stop sharing it too.",
    still_in: " This member is still in: {}.",
    invalid_duration: "Invalid duration: ",
    unknown_link: "No link \"{}\", neither imported nor in services.loquet.links.",
    no_link: "Loquet does not know which link leads to the members of \"{}\". \
Choose it with \"loquet group link <group> <link>\", among imported links and those of services.loquet.links.",
    always_open: "The permanent group \"{}\" is already open, with no time limit.",
    wider_opening: "This access is part of a wider opening, shown by \"loquet status\". \
Close that one entirely. Nothing changed.",
    filter_failed: "The firewall refused the change: {}. Nothing changed.",
    closed: "closed",
    open: "open",
    partly_open: "partly open",
    openings: "Openings",
    whole_group: "all members",
    until_reboot: "until reboot",
    time_left: "{} left",
    day: "d",
    not_open: "There is nothing to extend: this opening is not in progress. It may have expired, \
been closed, replaced or already extended. Nothing changed.",
    no_end: "This opening already lasts until reboot.",
    ending_soon: "An access is about to close",
    extend_button: "Extend by 30 min",
    not_extended: "Access not extended",
    lockdown: "LOCKDOWN: all group access is cut.
To lift it: loquet lockdown --lift",
    locked_down: "All group access is cut, even after a reboot.
To lift the lockdown: loquet lockdown --lift",
    lockdown_not_saved: "Everything is cut, but the lockdown will not survive a reboot: \
it could not be saved ({}). Fix this problem, then run \"loquet lockdown\" again.",
    no_opening_in_lockdown: "A lockdown is in effect: nothing can be opened. \
Lift it first with \"loquet lockdown --lift\".",
    no_lockdown: "No lockdown is in effect.",
    lockdown_failed: "THE LOCKDOWN FAILED, some access may still be open: {}. \
To stop everything, unplug the network or run \"sudo systemctl stop 'loquet-*link*' tailscaled\".",
    link_exists: "The link \"{}\" already exists. Choose another name, \
\"--name <name>\" on the command line, or remove this link first.",
    permanent_link: "The link \"{}\" is declared in the NixOS config: \
edit services.loquet.links, then rebuild the system.",
    invalid_link_name: "\"{}\" cannot be the name of a link: it takes 1 to 12 unaccented letters, \
digits, \"-\" or \"_\". Choose one, \
\"--name <name>\" on the command line. Nothing was imported.",
    unreadable_line: "Line {line} is unreadable. Nothing was imported.",
    invalid_value: "Line {line}: {} is wrong or repeated. Nothing was imported.",
    second_server: "Line {line}: a second server. A link has only one. Nothing was imported.",
    missing_option: "This file does not contain {}. Nothing was imported.",
    link_created: "Link \"{}\" created. It starts when a group that uses it is opened.",
    kept: "Kept",
    replaced: "Replaced",
    dropped: "Removed",
    encrypted: "encrypted for this machine",
    members_only: "only the addresses of the members",
    dns_domains: "only server addresses are kept",
    never_run: "command never run",
    original_left: "{} still contains the key in clear text.",
    delete_original: "{} still contains the key in clear text. Delete it? [y/N]",
    original_deleted: "File deleted.",
    sensitive: "sensitive",
    sensitive_accesses: "Sensitive accesses",
    sensitive_added: "Warning, sensitive access: {}. \
Opening it asks for the password, for 8 h at most.",
    password_for_sensitive: "Warning, sensitive access: {}. Your password is needed.",
    sensitive_too_long: "Sensitive access: {}. It only opens for 8 h at most, \
extensions included, and the requested or current opening lasts longer. Nothing changed.",
    changed_while_waiting: "While waiting for the password, another change widened \
what this request opens. Nothing changed: check \"loquet status\", then try again.",
    unknown_service: "No service \"{}\". \"loquet service list\" shows the catalog.",
    permanent_service: "The service \"{}\" is declared in the NixOS config: \
edit services.loquet.services, then rebuild the system.",
    builtin_service: "The service \"{}\" comes with Loquet. Create yours under another name, \
or replace it in services.loquet.services.",
    service_in_use: "This service is still permitted in: {}. Remove those permissions first.",
    unknown_port: "This service does not have exactly {}. \"loquet service list\" shows its ports.",
    nothing_left: "The exclusions leave no port.",
    conflicts: "Address conflicts",
    local_network: "also exists on the local network ({}). \
While access is open, the link wins for this address only.",
    address_disabled: "disabled while the conflict lasts: {}.",
    address_refused: "Address refused: {}. Nothing changed.",
    own_device_address: "it is the address of one of your own devices, declared in the NixOS config",
    own_address: "it is an address of this PC, or a special address",
    gateway: "it is the address of the router or another gateway",
    wireguard_server: "it is the address of a WireGuard server that this link needs to work",
    dns_server: "it is the address of the local network's DNS server",
    unreadable_network: "Loquet could not read the network state of this PC",
    names: "Simple names, on this PC only",
    no_name: "no name",
    name_refused: "Name refused: \"{}\". It must also work as a simple name on this PC: {}. Nothing changed.",
    unusable_name: "it takes at least one letter, only Latin letters, 63 characters at most, \
and nothing that reads as an address",
    no_primary: "choose the primary device with \"loquet member primary <member> <device>\", \
or primaryDevice in the NixOS config",
    no_usable_address: "no usable address",
    taken_by_this_pc: "\"{}\" already means this PC",
    taken_by_declared_host: "\"{}\" is already a host declared in the NixOS config (networking.hosts)",
    taken_by_own_device: "\"{}\" is already one of your own devices",
    taken_by_member: "\"{}\" is already the name of the member \"{member}\"",
    taken_by_device: "\"{}\" is already the name of the device \"{device}\" of \"{member}\"",
    shares_address: "may also lead to the other addresses of \"{}\", declared in the NixOS config \
with the same address",
    check_yes: "Yes: {member} can reach {port} on this PC.",
    check_no: "No: {member} cannot reach {port} on this PC.",
    check_unknown: "Cannot tell: {member} is permitted to reach {port} on this PC.",
    check_limit: "This test does not see what is blocked on the member's machine.",
    check_tailscale_limit: "Nor does it see the rules of the Tailscale account, which by default keeps a device \
shared with you from connecting to this PC, unless you also share this PC with that member.",
    yes: "yes",
    no: "no",
    unknown: "cannot tell",
    blocked_by_lockdown: "A lockdown is in effect. To lift it: loquet lockdown --lift",
    no_address: "In the group \"{}\", this member has no address that the link can reach. \
Add it with \"loquet device add\".",
    link_stopped: "The link \"{}\" is stopped. \"systemctl status 'loquet-*link*'\" tells why.",
    no_key: "The link \"{}\" goes through a relay, and nothing tells which key this address leads to. \
Invite them with \"loquet relay invite\", or declare the device with its publicKey in the NixOS config.",
    not_shared: "Tailscale does not show the device attached to \"{}\". It may no longer be shared, \
or Tailscale is stopped on this PC.",
    group_off: "The group \"{}\" is off, or open without this access. Open it with \"loquet open\".",
    opening_expired: "The opening of the group \"{}\" has expired. Reopen it with \"loquet open\".",
    not_permitted: "No permission of an open group gives this port. \
Add it with \"loquet permission add\".",
    not_listening: "Access is permitted, but no service listens on this port.",
    listens_locally: "Access is permitted, but the service only listens on this PC ({}).",
    listens_elsewhere: "Access is permitted, but the service only listens on {}, \
not on the address of the link.",
    redirected: "This PC sends this port elsewhere, probably to a Docker container, \
and Loquet does not see whether anything answers there.",
    check_failed: "The test could not be done: {}",
    declared_twice: "The NixOS config also declares a group \"{}\", which would stay open. \
First remove the one in Loquet with \"loquet group remove <group>\", then try again. \
Nothing changed.",
    also_in_nixos: "Also declared in the NixOS config, which keeps it active. \
To keep only the one in NixOS: \"loquet group remove <group>\".",
    export_header: "Group \"{}\" from Loquet. Import this file in your NixOS config and rebuild \
the system: the group becomes permanent, active from boot. Then remove the one in Loquet \
with \"loquet group remove <group>\".",
    export_declared_twice: "Warning, the NixOS config already declares a group \"{}\". If it comes \
from this code, just remove the one in Loquet with \"loquet group remove <group>\". \
Otherwise, do not import this code without renaming one of them: their permissions would add up.",
    export_sensitive: "Warning, sensitive access: {}. In NixOS it becomes permanent: \
open from boot, with no password and no time limit.",
    export_unreachable: "Addresses left out, because this PC has no address of the same family, \
IPv4 or IPv6, on the link: {}.",
    export_without_key: "Addresses left out, because the link goes through a relay and nothing tells \
which key they lead to: {}.",
    export_lost_services: "Services left out, because they no longer exist: {}.",
    export_without_tailscale: "Tailscale link left out, because a group declared in NixOS can only be reached \
through WireGuard: {}.",
    export_imported: "The imported link \"{old}\" is called \"{new}\" in this code, and its key is \
left for you to provide. Once the system is rebuilt, remove the old one, because a key cannot serve \
two links at once: \"loquet group link <group> {new}\" for the other groups that use it, \
then \"loquet link remove {old}\".",
    export_private_key: "To provide: Loquet never exports the private key. Put the value of \
PrivateKey, from the original WireGuard config, in a secret file outside the Nix store, then give \
its path here. With agenix, \"age.secrets.{}.file = ./{}.age;\" creates this one.",
    export_preshared_key: "To provide in the same way: the value of PresharedKey. With agenix, \
\"age.secrets.{}.file = ./{}.age;\".",
    unknown_shared: "No device of another Tailscale account matches \"{}\". \
\"loquet status\" shows those shared with you.",
    ambiguous_shared: "Several shared devices match \"{}\". Name the right one by its address, \
shown by \"loquet status\".",
    attached_elsewhere: "This shared device is already attached: {}. \
First remove it with \"loquet device detach\".",
    other_attachment: "\"{}\" is already attached to another Tailscale device. \
First remove it with \"loquet device detach\".",
    no_wireguard: "\"{}\" has no WireGuard address. Nothing changed.",
    no_tailscale: "\"{}\" is not attached to any Tailscale device. Nothing changed.",
    only_tailscale: "The group \"{}\" can only be reached through Tailscale, and a group declared in NixOS \
only through WireGuard. It cannot be exported.",
    can_carry_internet: "To send all Internet traffic through it: loquet vpn on {}\nThe first time, your password is needed.",
    tunnel_only: "for the full tunnel only",
    internet_during_tunnel: ", and the whole Internet during the full tunnel",
    full_tunnel: "Full tunnel",
    tunnel_off: "off",
    tunnel_connecting: "waiting: the server has not answered yet, the Internet is blocked",
    tunnel_active: "active: all Internet traffic goes through this link",
    tunnel_blocked: "down: the Internet is blocked until it comes back",
    tunnel_direct: "down: Internet traffic goes direct until it comes back",
    tunnel_dns: "DNS: {}, through the tunnel",
    tunnel_system_dns: "DNS: none is declared for this link. This PC keeps its own, reached through the tunnel: \
the one of a home router may stop answering.",
    tunnel_no_ipv6: "IPv6: blocked towards the Internet, because the tunnel has none",
    tunnel_lan: "Local network: reachable",
    tunnel_no_lan: "Local network: unreachable",
    tunnel_in_lockdown: "The lockdown does not touch it: it lets nobody in. To stop it: loquet vpn off",
    no_tunnel_links: "No link can be used as a full tunnel. Import a WireGuard config that carries the whole \
Internet, or turn on fullTunnel.allow in services.loquet.links.",
    away_links: "Links started away from a known network",
    at_home: "on the known network",
    away: "away",
    no_network: "network not recognized yet",
    running: "running",
    stopped: "stopped",
    full_tunnel_not_allowed: "The link \"{}\" is declared in the NixOS config without a full tunnel: turn on \
services.loquet.links.<link>.fullTunnel.allow, then rebuild the system.",
    relay_is_no_tunnel: "\"{}\" goes through a relay, which only forwards from one PC to another: it cannot be used as a full tunnel. Nothing changed.",
    no_full_tunnel_here: "The full tunnel only works on NixOS for now. Nothing changed.",
    not_whole_internet: "The link \"{}\" cannot be used as a full tunnel: its config does not carry the whole Internet \
(AllowedIPs = 0.0.0.0/0), or it was imported before Loquet kept track of it. In that case, remove it \
with \"loquet link remove\" and import it again.",
    link_not_started: "The link \"{}\" did not start. \"systemctl status 'loquet-*link*'\" tells why. \
Nothing changed.",
    tunnel_failed: "The full tunnel could not be changed: {}. Nothing changed.",
    no_tunnel: "No full tunnel is in progress.",
    tunnel_busy: "A change of the full tunnel is already in progress. Try again in a moment.",
    link_is_tunnel: "All Internet traffic currently goes through \"{}\". First stop the full tunnel with \"loquet vpn off\".",
    enter_code: "Invitation code:",
    received_on_local_network: "it also exists on the local network of this PC",
    relay_pending: "The relay still has to forget removed PCs: {}. Try again once it responds, \
or add \"--force\" on the command line if it no longer exists.",
    contacting_relay: "Contacting the relay...",
    invitation_ready: "Give this code to \"{}\", and to nobody else: it works only once. On their side: loquet relay join, then this code.\nNothing is open to them. This PC will add them by itself once they answer.",
    only_known: "You do not run this relay: this code only works for someone who is already on it.",
    relay_silent: "The relay is not responding. The invitation is cancelled: try again later.",
    relay_silent_join: "The relay has not answered yet. Loquet keeps trying: \"loquet relay list\" tells how it is going.",
    waiting_for_inviter: "The relay has the invitation, but the PC on the other side does not answer, it is probably off. Everything will finish by itself once it is on: \"loquet relay list\" tells how it is going.",
    joined: "\"{}\" is now a member. Nothing is open to them: choose what they can reach with \"loquet permission add\".",
    joined_relay: "This PC is on the relay, through the link \"{}\".",
    can_invite: "You can invite someone with \"loquet relay invite <member>\".",
    invitation_gone: "This invitation is no longer valid: it has expired, been cancelled or refused, or already been used. Ask for another one.",
    only_known_pcs: "This invitation only works for a PC that is already on this relay. Ask the person who runs it for an invitation.",
    not_registered: "The relay no longer knows this PC. Ask the person who runs it for a new invitation.",
    relay_full: "The relay has too many PCs or pending invitations.",
    tampered: "The answer received was not written with this code, or a key was changed on the way. Nothing was added, and this invitation is no longer valid.",
    unsafe_address: "The address given by the relay or by the other PC is already used here, or cannot be used. Nothing was added.",
    cannot_add: "The group or link of this invitation changed in the meantime. Nothing was added.",
    phone_sensitive: "This group currently opens a sensitive access, like SSH. Close it, then try again. Nothing was added.",
    phone_silent: "The relay is not responding, or it is too old for phones: update it. Nothing was added.",
    phone_scan: "For {}: in the WireGuard app, \"+\", then \"Scan from QR code\".\nThis code contains its key: show it to nobody else. Enter to erase it.",
    phone_too_small: "Enlarge this window, or shrink its characters, to see the QR code.\nIt needs {columns} columns and {rows} lines. Enter to give up.",
    phone_added: "\"{}\" is added, with the same access as the other devices of this member. The code is not kept anywhere: if it was not read, remove it with \"loquet device remove <member> {}\", then start again.",
    phone_secret: "This config contains its key: give it only to that person, then delete it.",
    phone_addresses: "This file must give the phone a single IPv4 address: the app accepts nothing else. Nothing was added.",
    phone_unknown_server: "None of your links leads to the server of this file. First import the config of this PC on the same router or server. Nothing was added.",
    phone_several_groups: "Several groups go through this link: {}. Choose one with \"--group <group>\". Nothing was added.",
    phone_file_added: "\"{}\" is added, with the same access as the other devices of this member. Nothing new is open. If the QR code was not read, keep this file and start again.",
    other_server: "This file is not for the server of the link \"{}\". Take the one that the same router or server gave to the phone. Nothing changed.",
    own_config: "This file is the one of this PC, on the link \"{}\". It takes another one, created for the phone on your router or server. Nothing changed.",
    too_far: "The phone has the address {}, too different from the one of this PC: the app would refuse it. It takes two private addresses with the same first two numbers, such as 10.0.0.2 and 10.0.0.3. Nothing changed.",
    address_taken: "Another device already has this address: {}. Nothing changed.",
    device_exists: "This member already has a device \"{}\", at another address. Choose another name. Nothing changed.",
    no_relays: "No relays. \"loquet relay join\" joins one.",
    may_invite: "you run it",
    invited: "{}: invited, no answer yet ({hours} h left)",
    joining: "{}: invited you, waiting for their PC",
    joining_relay: "waiting for the relay",
    to_separate: "removed PCs that the relay still has to forget: {}",
    only_relay: "The group \"{}\" is reached through a relay joined with an invitation. The key of this link never leaves this PC: the group cannot be exported.",
    unreadable_invitation: "This is not an invitation code, or a part of it is missing. It starts with \"loquet1-\".",
    expired_invitation: "This invitation has expired. Ask for another one.",
    own_invitation: "This invitation comes from this PC: it is for someone else.",
    no_invitation: "No pending invitation with \"{}\".",
    no_relay: "This PC is not on any relay. Join one with \"loquet relay join\".",
    several_relays: "This PC is on several relays. Choose one with \"--relay <link>\", among those of \"loquet relay list\".",
    not_relay: "\"{}\" is not the link of a relay joined with an invitation. \"loquet relay list\" shows them.",
    other_link: "The group \"{}\" is reached through another link. Choose another one with \"--group <group>\". Nothing changed.",
    relay_in_use: "These members are still reached through this relay: {}. Remove them first, so that the relay forgets them too.",
    leaves_relay: "\"{}\" will also be removed from the relay, as soon as it responds.",
    shares: "Shares",
    no_shares: "Nothing is shared.",
    shared: "\"{}\" is shared with {with}, {left}:",
    share_link: "This was a link to {}: that path is what is shared.",
    share_by_name: "if this PC is known there by this name",
    share_group: "the group {}",
    share_with_whom: "Say who to share with: \"--with\", then a member, a group, one of your PCs or own-devices.",
    share_unknown: "No member, group or PC of yours \"{}\". For all your PCs: \"--with own-devices\".",
    share_ambiguous: "\"{}\" is both a member and a group. Choose with \"--member\" or \"--group\", instead of \"--with\".",
    share_ambiguous_own: "\"{}\" is both one of your PCs and a member or a group. For the latter: \"--member\" or \"--group\", instead of \"--with\". For all your PCs: \"--with own-devices\".",
    unknown_share: "No share \"{}\". \"loquet share list\" shows them.",
    several_shares: "Several shares match. Give the number of only one:",
    share_as_root: "Sharing is never done as root. Run this command from your own account.",
    share_not_started: "The share did not start. Your account needs an open session. ({})",
    share_has_no_sandbox: "This system forbids the sandbox that keeps a share away from the rest of your files \
(kernel.apparmor_restrict_unprivileged_userns, as on Ubuntu): loquet share does not work here. Nothing changed.",
    share_no_file: "There is nothing here: {}",
    share_unreadable: "Your account cannot read: {}",
    share_not_a_file: "This is neither a file nor a folder: {}",
    share_strange_name: "A browser cannot read the name of this file. Rename it: {}",
    share_too_wide: "Loquet shares neither the root folder nor a whole home folder: it contains keys and passwords. Share a more precise folder than {}",
    share_like_home: "This folder contains \"{found}\": it looks like a whole home folder, with keys and passwords. Share a more precise folder than {}",
    share_page_alone: "Only this page is shared, without its images and styles if they are in other files. To give them too, share its folder.",
    share_hidden: "Loquet shares nothing hidden: these files often contain keys or passwords. Copy what you want to share elsewhere. {}",
    share_system: "Loquet does not share system folders, which may contain secrets. Copy what you want to share elsewhere. {}",
    nobody_to_share_with: "Nobody could reach this share: none of their devices has an address right now.",
    port_taken: "Port {} is already used, or gives a sensitive access.",
    no_free_port: "Every port from 8000 to 8999 is already used.",
    too_many_shares: "There are already too many shares. Stop one with \"loquet share stop\".",
    shared_with_group: "A share is in progress with the whole group \"{}\". First stop it with \"loquet share stop\". Nothing changed.",
    share_failed: "The share did not start: {}",
    tray: tray::text::ENGLISH,
    tui: text::ENGLISH,
};

/// `fr`, sinon l'anglais.
pub fn in_language(language: &str) -> &'static Messages {
    if language == "fr" { &FRENCH } else { &ENGLISH }
}

impl Messages {
    /// Ce qui ne va pas dans la ligne de commande. Rien si elle est seulement vide.
    pub fn usage_error(&self, error: &UsageError) -> Option<String> {
        Some(match error {
            UsageError::MissingCommand => return None,
            UsageError::MissingArgument => self.missing_argument.to_owned(),
            UsageError::UnknownCommand(name) => format!("{}{name}", self.unknown_command),
            UsageError::UnexpectedArgument(argument) => {
                format!("{}{argument}", self.unexpected_argument)
            }
            UsageError::InvalidAddress(address) => format!("{}{address}", self.invalid_address),
            UsageError::InvalidPort(port) => format!("{}{port}", self.invalid_port),
            UsageError::ShareWithWhom => self.share_with_whom.to_owned(),
            UsageError::InvalidDuration(duration) => {
                format!("{}{duration}", self.invalid_duration)
            }
        })
    }

    pub fn refusal(&self, refusal: &Refusal) -> String {
        let (template, detail) = match refusal {
            Refusal::NameUnavailable(name, problem) => {
                return names::refusal(name, problem, self);
            }
            Refusal::PermanentGroup(name) => (self.permanent_group, name.clone()),
            Refusal::PermanentMember(name) => (self.permanent_member, name.clone()),
            Refusal::UnknownGroup(name) => (self.unknown_group, name.clone()),
            Refusal::GroupExists(name) => (self.group_exists, name.clone()),
            Refusal::UnknownMember(name) => (self.unknown_member, name.clone()),
            Refusal::AlreadyMember(name) => (self.already_member, name.clone()),
            Refusal::NotMember(name) => (self.not_member, name.clone()),
            Refusal::UnknownDevice(name) => (self.unknown_device, name.clone()),
            Refusal::UnknownAddress(address) => (self.unknown_address, address.to_string()),
            Refusal::UnknownPermission => (self.unknown_permission, String::new()),
            // Le nom refusé peut contenir de quoi dérégler le terminal.
            Refusal::InvalidName(name) => (self.invalid_name, name.escape_debug().to_string()),
            Refusal::NotAuthorized | Refusal::NoAgent => (self.not_authorized, String::new()),
            Refusal::GroupReplaced(name) => (self.group_replaced, name.clone()),
            Refusal::Busy => (self.busy, String::new()),
            Refusal::SaveFailed(error) => (self.save_failed, error.clone()),
            Refusal::UnknownLink(name) => (self.unknown_link, name.clone()),
            Refusal::LinkExists(name) => (self.link_exists, name.clone()),
            Refusal::PermanentLink(name) => (self.permanent_link, name.clone()),
            Refusal::NoLink(name) => (self.no_link, name.clone()),
            Refusal::AlwaysOpen(name) => (self.always_open, name.clone()),
            Refusal::DeclaredTwice(name) => (self.declared_twice, name.clone()),
            Refusal::WiderOpening => (self.wider_opening, String::new()),
            Refusal::NotOpen => (self.not_open, String::new()),
            Refusal::NoEnd => (self.no_end, String::new()),
            Refusal::UnknownService(name) => {
                (self.unknown_service, name.escape_debug().to_string())
            }
            Refusal::PermanentService(name) => (self.permanent_service, name.clone()),
            Refusal::BuiltinService(name) => (self.builtin_service, name.clone()),
            Refusal::ServiceInUse(groups) => (self.service_in_use, groups.join(", ")),
            Refusal::UnknownPort(range) => (self.unknown_port, range.to_string()),
            Refusal::NothingLeft => (self.nothing_left, String::new()),
            Refusal::SensitiveTooLong(names) => (self.sensitive_too_long, names.join(", ")),
            Refusal::ChangedWhileWaiting => (self.changed_while_waiting, String::new()),
            Refusal::FilterFailed(error) => (self.filter_failed, error.clone()),
            Refusal::Lockdown => (self.no_opening_in_lockdown, String::new()),
            Refusal::NoLockdown => (self.no_lockdown, String::new()),
            Refusal::LockdownFailed(error) => (self.lockdown_failed, error.clone()),
            Refusal::CheckFailed(error) => (self.check_failed, error.clone()),
            Refusal::UnknownShared(word) => (self.unknown_shared, word.escape_debug().to_string()),
            Refusal::AmbiguousShared(word) => (self.ambiguous_shared, word.clone()),
            Refusal::AttachedElsewhere { member, device } => {
                (self.attached_elsewhere, format!("{member}, {device}"))
            }
            Refusal::OtherAttachment(device) => (self.other_attachment, device.clone()),
            Refusal::LinkNotOnDevice(device, link) => {
                let template = match link {
                    LinkKind::Wireguard => self.no_wireguard,
                    LinkKind::Tailscale => self.no_tailscale,
                };
                (template, device.clone())
            }
            Refusal::OnlyTailscale(group) => (self.only_tailscale, group.clone()),
            Refusal::FullTunnelNotAllowed(link) => (self.full_tunnel_not_allowed, link.clone()),
            Refusal::RelayIsNoTunnel(link) => (self.relay_is_no_tunnel, link.clone()),
            Refusal::NoFullTunnelHere => (self.no_full_tunnel_here, String::new()),
            Refusal::NotWholeInternet(link) => (self.not_whole_internet, link.clone()),
            Refusal::LinkNotStarted(link) => (self.link_not_started, link.clone()),
            Refusal::TunnelFailed(error) => (self.tunnel_failed, error.clone()),
            Refusal::NoTunnel => (self.no_tunnel, String::new()),
            Refusal::TunnelBusy => (self.tunnel_busy, String::new()),
            Refusal::LinkIsTunnel(link) => (self.link_is_tunnel, link.clone()),
            Refusal::OnlyRelay(group) => (self.only_relay, group.clone()),
            Refusal::UnreadableInvitation => (self.unreadable_invitation, String::new()),
            Refusal::ExpiredInvitation => (self.expired_invitation, String::new()),
            Refusal::OwnInvitation => (self.own_invitation, String::new()),
            Refusal::OnlyKnownPcs => (self.only_known_pcs, String::new()),
            Refusal::NoInvitation(name) => (self.no_invitation, name.escape_debug().to_string()),
            Refusal::NoRelay => (self.no_relay, String::new()),
            Refusal::SeveralRelays => (self.several_relays, String::new()),
            Refusal::NotRelay(name) => (self.not_relay, name.escape_debug().to_string()),
            Refusal::InvalidLinkName(name) => return self.bad_link_name(name),
            Refusal::OtherLink(group) => (self.other_link, group.clone()),
            Refusal::OtherServer(link) => (self.other_server, link.clone()),
            Refusal::OwnConfig(link) => (self.own_config, link.clone()),
            Refusal::TooFar(address) => (self.too_far, address.to_string()),
            Refusal::AddressTaken {
                address,
                member,
                device,
            } => (
                self.address_taken,
                format!("{address}, {device} ({member})"),
            ),
            Refusal::DeviceExists(device) => (self.device_exists, device.clone()),
            Refusal::RelayPending(count) => (self.relay_pending, count.to_string()),
            Refusal::RelayInUse(members) => (self.relay_in_use, members.join(", ")),
            Refusal::NobodyToShareWith => (self.nobody_to_share_with, String::new()),
            Refusal::PortTaken(port) => (self.port_taken, port.to_string()),
            Refusal::NoFreePort => (self.no_free_port, String::new()),
            Refusal::TooManyShares => (self.too_many_shares, String::new()),
            Refusal::UnknownShare(number) => (self.unknown_share, number.to_string()),
            Refusal::SharedWithGroup(group) => (self.shared_with_group, group.clone()),
            Refusal::ShareFailed(error) => (self.share_failed, error.clone()),
            Refusal::AddressConflict(address, kind) => (
                self.address_refused,
                format!("{address}, {}", self.conflict_reason(kind)),
            ),
        };
        template.replace("{}", &detail)
    }

    pub fn bad_link_name(&self, name: &str) -> String {
        let name = name.escape_debug().to_string();
        self.invalid_link_name.replace("{}", &name)
    }

    /// Pourquoi une config WireGuard ne peut pas être importée.
    pub fn config_error(&self, error: &ConfigError) -> String {
        let (template, line, option) = match error {
            ConfigError::Unreadable(line) => (self.unreadable_line, *line, ""),
            ConfigError::InvalidValue(line, option) => (self.invalid_value, *line, *option),
            ConfigError::SecondServer(line) => (self.second_server, *line, ""),
            ConfigError::Missing(option) => (self.missing_option, 0, *option),
        };
        template
            .replace("{line}", &line.to_string())
            .replace("{}", option)
    }

    /// Une ligne de `status`.
    pub fn conflict(&self, conflict: &Conflict) -> String {
        let Conflict {
            member,
            device,
            address,
            kind,
        } = conflict;
        let template = match kind {
            ConflictKind::LocalNetwork(_) => self.local_network,
            _ => self.address_disabled,
        };
        let consequence = template.replace("{}", self.conflict_reason(kind));
        format!("{member}: {device} ({address}) {consequence}")
    }

    pub fn conflict_reason<'a>(&self, kind: &'a ConflictKind) -> &'a str {
        match kind {
            ConflictKind::LocalNetwork(interface) => interface,
            ConflictKind::ReceivedOnLocalNetwork(_) => self.received_on_local_network,
            ConflictKind::OwnAddress => self.own_address,
            ConflictKind::OwnDevice => self.own_device_address,
            ConflictKind::Gateway => self.gateway,
            ConflictKind::WireguardServer => self.wireguard_server,
            ConflictKind::DnsServer => self.dns_server,
            ConflictKind::UnreadableNetwork => self.unreadable_network,
        }
    }

    /// Le rappel après le retrait d'un membre.
    pub fn reminder(&self, member: &RemovedMember) -> String {
        let mut parts = Vec::new();
        // Sans appareil, on ne sait pas : le serveur a pu recevoir sa config d'avance.
        if member.relay {
            if member.still_in.is_empty() {
                parts.push(self.leaves_relay.replace("{}", &member.name));
            }
        } else if member.links.is_empty() || member.links.contains(&LinkKind::Wireguard) {
            parts.push(self.delete_config.replace("{}", &member.name));
        }
        if member.links.contains(&LinkKind::Tailscale) {
            parts.push(self.stop_sharing.replace("{}", &member.name));
        }
        let mut reminder = parts.join(" ");
        if !member.still_in.is_empty() {
            reminder += &self.still_in.replace("{}", &member.still_in.join(", "));
        }
        reminder.trim_start().to_owned()
    }

    /// Les textes dans la langue du système.
    pub fn from_env() -> &'static Self {
        // Ordre POSIX : la première variable non vide décide.
        let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
            .into_iter()
            .filter_map(|name| env::var(name).ok())
            .find(|value| !value.is_empty())
            .unwrap_or_default();
        match locale.split(['_', '.', '@']).next() {
            Some("fr") => &FRENCH,
            _ => &ENGLISH,
        }
    }
}
