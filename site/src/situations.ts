import type { Outil } from "./outils";

interface Texte {
  nom: string;
  texte: string;
}

/** Les cas concrets, dans l'ordre du menu. */
export const situations: { adresse: string; outil: Outil; fr: Texte; en: Texte }[] = [
  {
    adresse: "montrer-mon-site",
    outil: "site",
    fr: { nom: "Montrer mon site", texte: "Un ami ouvre le site que tu développes, sans le mettre en ligne." },
    en: { nom: "Show my site", texte: "A friend opens the site you are building, without putting it online." },
  },
  {
    adresse: "jouer-ce-soir",
    outil: "jeu",
    fr: { nom: "Jouer ce soir", texte: "Tes amis rejoignent ton serveur Minecraft pour la soirée." },
    en: { nom: "Play tonight", texte: "Your friends join your Minecraft server for the evening." },
  },
  {
    adresse: "preter-ssh",
    outil: "ssh",
    fr: { nom: "Prêter un accès SSH", texte: "Quelqu’un te dépanne pendant une heure, pas plus." },
    en: { nom: "Lend SSH access", texte: "Someone helps you out for one hour, no more." },
  },
  {
    adresse: "donner-un-fichier",
    outil: "dossier",
    fr: { nom: "Donner un fichier", texte: "Un fichier ou un dossier s’ouvre dans son navigateur." },
    en: { nom: "Send a file", texte: "A file or a folder opens in their browser." },
  },
  {
    adresse: "relier-un-telephone",
    outil: "telephone",
    fr: { nom: "Relier un téléphone", texte: "Un QR code suffit, avec l’application WireGuard." },
    en: { nom: "Connect a phone", texte: "A QR code is enough, with the WireGuard app." },
  },
  {
    adresse: "inviter-un-ami",
    outil: "ami",
    fr: { nom: "Inviter un ami", texte: "Un code à usage unique relie vos deux PC." },
    en: { nom: "Invite a friend", texte: "A code that works once connects your two PCs." },
  },
  {
    adresse: "relier-mes-pc",
    outil: "pcs",
    fr: { nom: "Relier mes propres PC", texte: "Tout est ouvert entre tes machines, en permanence." },
    en: { nom: "Connect my own PCs", texte: "Everything is open between your machines, always." },
  },
  {
    adresse: "une-seule-personne",
    outil: "cible",
    fr: { nom: "Ouvrir à une seule personne", texte: "Une personne ou un seul port, sans ouvrir tout le groupe." },
    en: { nom: "Open to one person only", texte: "One person or one port, without opening the whole group." },
  },
  {
    adresse: "conteneur-docker",
    outil: "conteneur",
    fr: { nom: "Ouvrir un conteneur", texte: "Un port publié par Docker suit les mêmes règles." },
    en: { nom: "Open a container", texte: "A port published by Docker follows the same rules." },
  },
  {
    adresse: "joindre-chez-un-ami",
    outil: "sortie",
    fr: { nom: "Joindre un ami", texte: "Utilise ce qu’il t’ouvre, et limite ce qui sort de ton PC." },
    en: { nom: "Reach a friend", texte: "Use what they open to you, and limit what leaves your PC." },
  },
  {
    adresse: "tout-internet",
    outil: "globe",
    fr: { nom: "Tout passer par un serveur", texte: "Au café ou à l’hôtel, tout ton trafic passe par chez toi." },
    en: { nom: "Route all traffic", texte: "At a café or a hotel, all your traffic goes through home." },
  },
  {
    adresse: "tout-couper",
    outil: "coupure",
    fr: { nom: "Tout couper", texte: "Une commande ferme tout, même après un redémarrage." },
    en: { nom: "Cut everything", texte: "One command closes it all, even after a reboot." },
  },
  {
    adresse: "retirer-quelquun",
    outil: "retirer",
    fr: { nom: "Retirer quelqu’un", texte: "Une personne ou un appareil perdu n’entre plus jamais." },
    en: { nom: "Remove someone", texte: "A person or a lost device never gets in again." },
  },
  {
    adresse: "acces-permanent",
    outil: "permanent",
    fr: { nom: "Garder un accès ouvert", texte: "Un groupe écrit dans NixOS, actif dès le démarrage." },
    en: { nom: "Keep access open", texte: "A group written in NixOS, active from startup." },
  },
  {
    adresse: "importer-wireguard",
    outil: "importer",
    fr: { nom: "Importer une config WireGuard", texte: "On t’a donné un fichier .conf ? Il devient un lien." },
    en: { nom: "Import a WireGuard config", texte: "Got a .conf file from someone? It becomes a link." },
  },
  {
    adresse: "tailscale",
    outil: "reseau",
    fr: { nom: "Utiliser Tailscale", texte: "Les appareils partagés suivent les mêmes règles. Expérimental." },
    en: { nom: "Use Tailscale", texte: "Shared devices follow the same rules. Experimental." },
  },
];
