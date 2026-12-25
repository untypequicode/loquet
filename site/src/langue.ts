/** Les deux langues du site. Le français est à la racine, l'anglais sous /en/. */
export type Langue = "fr" | "en";

/** Celle de la page en cours, depuis `Astro`. */
export const langueDe = (astro: { currentLocale?: string | undefined; url: URL }): Langue =>
  astro.currentLocale === "en" || /^\/en(\/|$)/.test(astro.url.pathname) ? "en" : "fr";

/** Celle d'une entrée de la collection, d'après son identifiant. */
export const langueDuFichier = (id: string): Langue => (/^en(\/|$)/.test(id) ? "en" : "fr");

export const prefixe = (langue: Langue) => (langue === "en" ? "/en" : "");

/**
 * Les adresses anglaises. Pendant la construction, les pages gardent le même chemin dans les deux
 * langues, ce qui les relie entre elles ; `adresses.mjs` renomme ensuite celles de /en/.
 */
export const adressesAnglaises: Record<string, string> = {
  commencer: "get-started",
  installer: "install",
  "comprendre/idees": "understand/basics",
  "comprendre/sens": "understand/directions",
  "comprendre/liens": "understand/links",
  "comprendre/durees": "understand/durations",
  "comprendre/acces-sensibles": "understand/sensitive-access",
  "comprendre/securite": "understand/security",
  cas: "use-cases",
  "cas/montrer-mon-site": "use-cases/show-my-site",
  "cas/jouer-ce-soir": "use-cases/play-tonight",
  "cas/preter-ssh": "use-cases/lend-ssh",
  "cas/donner-un-fichier": "use-cases/send-a-file",
  "cas/relier-un-telephone": "use-cases/connect-a-phone",
  "cas/inviter-un-ami": "use-cases/invite-a-friend",
  "cas/relier-mes-pc": "use-cases/connect-my-pcs",
  "cas/une-seule-personne": "use-cases/one-person-only",
  "cas/conteneur-docker": "use-cases/docker-container",
  "cas/joindre-chez-un-ami": "use-cases/reach-a-friend",
  "cas/tout-internet": "use-cases/route-all-traffic",
  "cas/tout-couper": "use-cases/cut-everything",
  "cas/retirer-quelquun": "use-cases/remove-someone",
  "cas/acces-permanent": "use-cases/permanent-access",
  "cas/importer-wireguard": "use-cases/import-wireguard",
  "cas/tailscale": "use-cases/tailscale",
  invite: "invited",
  depannage: "troubleshooting",
  commandes: "commands",
  interface: "interface",
  nixos: "nixos",
};
