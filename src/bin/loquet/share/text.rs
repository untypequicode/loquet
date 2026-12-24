//! Les textes des pages que voit celui qui reçoit un partage, en français et en anglais.

pub struct Texts {
    pub language: &'static str,
    pub parent: &'static str,
    pub empty: &'static str,
    /// `{}` : le nombre de lignes montrées, puis en tout.
    pub more: &'static str,
    pub folder: &'static str,
    /// Des octets aux gigaoctets.
    pub units: [&'static str; 5],
    pub decimal: &'static str,
    pub read_only: &'static str,

    // La page des membres. `{}` : le nom du PC.
    pub open_to_you: &'static str,
    pub nothing_open: &'static str,
    pub no_limit: &'static str,
    pub by_loquet: &'static str,
    pub nothing_here: (&'static str, &'static str),

    // Les erreurs : le titre, puis l'explication.
    pub missing: (&'static str, &'static str),
    pub replaced: (&'static str, &'static str),
    pub this_pc: (&'static str, &'static str),
    /// `{}` : l'adresse à ouvrir.
    pub wrong_host: (&'static str, &'static str),
    pub not_allowed: (&'static str, &'static str),
    pub bad_request: (&'static str, &'static str),
}

pub const FRENCH: Texts = Texts {
    language: "fr",
    parent: "Dossier parent",
    empty: "Ce dossier est vide.",
    more: "Ce dossier est trop grand pour être montré en entier : voici les {} premiers éléments sur {}. \
Les autres s'ouvrent par leur adresse exacte.",
    folder: "dossier",
    units: ["o", "ko", "Mo", "Go", "To"],
    decimal: ",",
    read_only: "Partagé avec Loquet, en lecture seule.",
    open_to_you: "Ouvert pour toi sur {}",
    nothing_open: "Rien à joindre pour l'instant.",
    no_limit: "sans limite",
    by_loquet: "Cette page se met à jour seule. Tu es le seul à voir celle-ci. Par Loquet.",
    nothing_here: ("Introuvable", "Il n'y a rien à cette adresse."),
    missing: ("Introuvable", "Il n'y a rien de partagé à cette adresse."),
    replaced: (
        "Fichier remplacé",
        "Ce fichier a été supprimé ou remplacé depuis qu'il est partagé. Demande qu'il soit \
partagé à nouveau.",
    ),
    this_pc: (
        "Réservé aux destinataires",
        "Ce partage ne s'ouvre pas depuis ce PC : seuls ses destinataires le joignent.",
    ),
    wrong_host: (
        "Adresse refusée",
        "Loquet n'accepte pas ce nom de domaine, qui pourrait appartenir à un site piégé. Ouvre \
plutôt {}",
    ),
    not_allowed: ("Lecture seule", "Ce partage se lit, et c'est tout."),
    bad_request: (
        "Demande illisible",
        "Cette demande n'est pas celle d'un navigateur.",
    ),
};

pub const ENGLISH: Texts = Texts {
    language: "en",
    parent: "Parent folder",
    empty: "This folder is empty.",
    more: "This folder is too large to be shown whole: here are the first {} of its {} items. The others \
open by their exact address.",
    folder: "folder",
    units: ["B", "kB", "MB", "GB", "TB"],
    decimal: ".",
    read_only: "Shared with Loquet, read-only.",
    open_to_you: "Open to you on {}",
    nothing_open: "Nothing to reach right now.",
    no_limit: "no limit",
    by_loquet: "This page updates by itself. Only you see this one. By Loquet.",
    nothing_here: ("Not found", "There is nothing at this address."),
    missing: ("Not found", "Nothing is shared at this address."),
    replaced: (
        "File replaced",
        "This file was deleted or replaced since it was shared. Ask for it to be shared again.",
    ),
    this_pc: (
        "Recipients only",
        "This share does not open from this PC: only its recipients can reach it.",
    ),
    wrong_host: (
        "Address refused",
        "Loquet does not accept this domain name, which could belong to a malicious site. Open \
this instead: {}",
    ),
    not_allowed: ("Read-only", "This share can be read, and nothing else."),
    bad_request: (
        "Unreadable request",
        "This request does not come from a browser.",
    ),
};
