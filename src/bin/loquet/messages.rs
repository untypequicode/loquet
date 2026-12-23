//! Tous les textes affichés, en français et en anglais. Un champ oublié dans une
//! langue empêche la compilation.

use std::env;

use loquet::protocol::{Refusal, RemovedMember};

use crate::args::UsageError;

pub struct Messages {
    pub usage: &'static str,
    pub no_groups: &'static str,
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
    pub still_in: &'static str,
}

const FRENCH: Messages = Messages {
    usage: "\
Utilisation :
  loquet status [--json]                              Affiche les groupes et leur état

  loquet group add <groupe>                           Crée un groupe, éteint
  loquet group rename <groupe> <nouveau nom>
  loquet group remove <groupe>

  loquet member add <groupe> <membre>                 Demande le mot de passe
  loquet member remove <groupe> <membre>

  loquet device add <membre> <appareil> <adresse>...  Crée l'appareil ou complète ses adresses
  loquet device remove <membre> <appareil> [<adresse>...]

  loquet permission add <groupe> [--member <membre>] in|out tcp|udp <port>
  loquet permission remove <groupe> [--member <membre>] in|out tcp|udp <port>

<port> : un port (80) ou une plage (3000-3999).
in : ce que les membres peuvent joindre sur ce PC. out : ce que ce PC peut joindre
chez eux. Tout est permis en sortie jusqu'au premier port « out » du groupe, et
« permission add <groupe> out all » rétablit cela.",
    no_groups: "Aucun groupe.",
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
    still_in: " Ce membre est encore dans : {}.",
};

const ENGLISH: Messages = Messages {
    usage: "\
Usage:
  loquet status [--json]                            Show the groups and their state

  loquet group add <group>                          Create a group, turned off
  loquet group rename <group> <new name>
  loquet group remove <group>

  loquet member add <group> <member>                Asks for the password
  loquet member remove <group> <member>

  loquet device add <member> <device> <address>...  Create the device or add addresses
  loquet device remove <member> <device> [<address>...]

  loquet permission add <group> [--member <member>] in|out tcp|udp <port>
  loquet permission remove <group> [--member <member>] in|out tcp|udp <port>

<port>: one port (80) or a range (3000-3999).
in: what members can reach on this PC. out: what this PC can reach on their devices.
Everything is allowed out until the group gets its first \"out\" port, and
\"permission add <group> out all\" restores that.",
    no_groups: "No groups.",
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
    still_in: " This member is still in: {}.",
};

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
        })
    }

    pub fn refusal(&self, refusal: &Refusal) -> String {
        let (template, detail) = match refusal {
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
            Refusal::NotAuthorized => (self.not_authorized, String::new()),
            Refusal::GroupReplaced(name) => (self.group_replaced, name.clone()),
            Refusal::Busy => (self.busy, String::new()),
            Refusal::SaveFailed(error) => (self.save_failed, error.clone()),
        };
        template.replace("{}", &detail)
    }

    /// Le rappel après le retrait d'un membre.
    pub fn reminder(&self, member: &RemovedMember) -> String {
        let mut reminder = self.delete_config.replace("{}", &member.name);
        if !member.still_in.is_empty() {
            reminder += &self.still_in.replace("{}", &member.still_in.join(", "));
        }
        reminder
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
