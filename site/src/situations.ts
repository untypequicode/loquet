import type { Outil } from "./outils";

/** Les cas concrets, dans l'ordre du menu. */
export const situations: { adresse: string; outil: Outil; nom: string; texte: string }[] = [
  { adresse: "montrer-mon-site", outil: "site", nom: "Montrer mon site", texte: "Un ami ouvre le site que tu développes, sans le mettre en ligne." },
  { adresse: "jouer-ce-soir", outil: "jeu", nom: "Jouer ce soir", texte: "Tes amis rejoignent ton serveur Minecraft pour la soirée." },
  { adresse: "preter-ssh", outil: "ssh", nom: "Prêter un accès SSH", texte: "Quelqu’un te dépanne pendant une heure, pas plus." },
  { adresse: "donner-un-fichier", outil: "dossier", nom: "Donner un fichier", texte: "Un fichier ou un dossier s’ouvre dans son navigateur." },
  { adresse: "relier-un-telephone", outil: "telephone", nom: "Relier un téléphone", texte: "Un QR code suffit, avec l’application WireGuard." },
  { adresse: "inviter-un-ami", outil: "ami", nom: "Inviter un ami", texte: "Un code à usage unique relie vos deux PC." },
  { adresse: "relier-mes-pc", outil: "pcs", nom: "Relier mes propres PC", texte: "Tout est ouvert entre tes machines, en permanence." },
  { adresse: "une-seule-personne", outil: "cible", nom: "Ouvrir à une seule personne", texte: "Une personne ou un seul port, sans ouvrir tout le groupe." },
  { adresse: "conteneur-docker", outil: "conteneur", nom: "Ouvrir un conteneur", texte: "Un port publié par Docker suit les mêmes règles." },
  { adresse: "joindre-chez-un-ami", outil: "sortie", nom: "Joindre un ami", texte: "Utilise ce qu’il t’ouvre, et limite ce qui sort de ton PC." },
  { adresse: "tout-internet", outil: "globe", nom: "Tout passer par un serveur", texte: "Au café ou à l’hôtel, tout ton trafic passe par chez toi." },
  { adresse: "tout-couper", outil: "coupure", nom: "Tout couper", texte: "Une commande ferme tout, même après un redémarrage." },
  { adresse: "retirer-quelquun", outil: "retirer", nom: "Retirer quelqu’un", texte: "Une personne ou un appareil perdu n’entre plus jamais." },
  { adresse: "acces-permanent", outil: "permanent", nom: "Garder un accès ouvert", texte: "Un groupe écrit dans NixOS, actif dès le démarrage." },
  { adresse: "importer-wireguard", outil: "importer", nom: "Importer une config WireGuard", texte: "On t’a donné un fichier .conf ? Il devient un lien." },
  { adresse: "tailscale", outil: "reseau", nom: "Utiliser Tailscale", texte: "Les appareils partagés suivent les mêmes règles. Expérimental." },
];
