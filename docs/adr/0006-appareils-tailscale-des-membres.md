# L'appareil Tailscale d'un membre est reconnu à son numéro

Un membre peut être joint par Tailscale, avec un appareil d'un autre compte. Loquet retient son numéro (`StableNodeID`) et son compte, jamais son nom ni son adresse : les deux peuvent passer à une autre machine. Un appareil retiré du compte puis revenu a un nouveau numéro : il faut l'associer à nouveau.

Un appareil a au plus deux liens, avec les mêmes autorisations : WireGuard, celui de son groupe, et Tailscale. Le lien préféré ne choisit que l'adresse de son nom. Sans choix, c'est WireGuard ; un lien ajouté ensuite ne déplace pas le nom.

## Quels appareils

Ceux que `tailscaled` montre et qui sont à un autre compte, ou partagés par lui. Jamais ceux de Mes PC : une même liste est coupée en deux, un appareil n'est donc jamais des deux côtés. Un appareil étiqueté que personne ne partage n'est proposé nulle part.

## Sans nouvelles, tout est bloqué

Au contraire de Mes PC, la liste n'est pas conservée. Si `tailscaled` ne répond plus, si le suivi (`loquet-own-devices`) s'arrête, ou au démarrage, ces appareils n'ont plus d'adresse et rien ne passe. Leur nom ne mène alors nulle part, sans bascule vers l'autre lien. Tout revient avec la liste, si l'ouverture est encore en cours.

Un appareil absent compte quand même pour le mot de passe : il reviendra sans rien demander.

## Limites

- **Groupes permanents** : par WireGuard seulement. Le numéro d'un appareil Tailscale n'a pas sa place dans une configuration écrite à la main, et rien ne passerait au démarrage. L'export le signale.
- **Règles de Tailscale** : elles s'ajoutent à celles de Loquet. Par défaut, un appareil partagé avec toi ne peut pas se connecter à ce PC : il faut aussi partager ce PC avec le membre.
- **Rechargement du pare-feu** : le suivi redémarre, ce qui coupe ces appareils un court instant.
- **Tailscale dans WireGuard** : entre deux machines qui ont les deux liens, Tailscale peut faire passer son propre trafic par le lien WireGuard. Quand Loquet arrête ce lien, Tailscale met quelques secondes à trouver un autre chemin. Les autorisations restent vérifiées à la sortie de Tailscale.
