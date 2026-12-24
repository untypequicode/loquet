//! Les textes propres à l'icône de la barre, en français et en anglais.

pub struct Texts {
    pub none_open: &'static str,
    pub one_open: &'static str,
    /// `{}` : leur nombre.
    pub many_open: &'static str,
    pub lockdown: &'static str,
    pub unreachable: &'static str,
    /// `{}` : les groupes.
    pub permanent: &'static str,
    /// `{group}`, et `{details}` : ce qui est ouvert et le temps restant.
    pub close: &'static str,
    pub open: &'static str,
    /// Après le nom du groupe. `{}` : les services.
    pub sensitive: &'static str,
    pub cut: &'static str,
    pub confirm_cut: &'static str,
    pub lift: &'static str,
    pub interface: &'static str,
    pub retry: &'static str,
    pub refused: &'static str,
    pub no_terminal: &'static str,
    /// `{}` : la commande.
    pub check_terminal: &'static str,
}

pub const FRENCH: Texts = Texts {
    none_open: "Aucun accès ouvert",
    one_open: "1 accès ouvert",
    many_open: "{} accès ouverts",
    lockdown: "Coupure d'urgence en cours",
    unreachable: "Loquet ne répond pas",
    permanent: "Permanent : {}",
    close: "Fermer {group} ({details})",
    open: "Ouvrir pour 2 h",
    sensitive: " (accès sensible : {})",
    cut: "Tout couper",
    confirm_cut: "Confirmer : couper tous les groupes",
    lift: "Lever la coupure",
    interface: "Ouvrir Loquet",
    retry: "Réessayer",
    refused: "Loquet n'a pas fait ce changement",
    no_terminal: "Loquet ne s'est pas ouvert",
    check_terminal: "La commande « {} » a échoué. \
Choisis ton terminal avec services.loquet.tray.terminal dans la config NixOS.",
};

pub const ENGLISH: Texts = Texts {
    none_open: "No open access",
    one_open: "1 open access",
    many_open: "{} open accesses",
    lockdown: "Lockdown in progress",
    unreachable: "Loquet is not responding",
    permanent: "Permanent: {}",
    close: "Close {group} ({details})",
    open: "Open for 2 h",
    sensitive: " (sensitive access: {})",
    cut: "Cut everything",
    confirm_cut: "Confirm: cut every group",
    lift: "Lift the lockdown",
    interface: "Open Loquet",
    retry: "Try again",
    refused: "Loquet did not make this change",
    no_terminal: "Loquet did not open",
    check_terminal: "The command \"{}\" failed. \
Choose your terminal with services.loquet.tray.terminal in the NixOS config.",
};
