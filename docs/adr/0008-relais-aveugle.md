# Un relais aveugle, qui reconnaît les paquets WireGuard sans les déchiffrer

Quand aucun PC n'est joignable d'Internet, il faut une machine publique au milieu. Le relais (`loquet-relay`) est un petit programme, sur un seul port UDP, qui transmet les paquets d'un PC à l'autre. Le chiffrement va d'un PC à l'autre : le relais ne peut ni lire, ni modifier, ni ouvrir quoi que ce soit.

Sur les PC, rien de plus que le WireGuard du noyau. Le lien a pour pair le relais, avec un maintien de connexion de 25 s, puis chaque appareil, avec sa propre clé et l'adresse du relais. La maquette (deux PC derrière des box fermées, un `ping` et une copie de fichier) a marché du premier coup : le repli prévu, un port par paire, n'a pas servi.

## Comment il trouve le destinataire

- **Où est un PC** : chaque PC a une session WireGuard ordinaire avec le relais, qui ne transporte rien. Une adresse n'est retenue que si le PC y a reçu un message du relais et y a répondu. Rejouer ou déplacer un paquet ne déplace donc personne.
- **Première poignée de main** (types 1 et 2) : `mac1` se calcule avec la clé publique du destinataire. Le relais essaie celles que l'expéditeur a le droit de joindre.
- **La suite** (types 3 et 4) : chaque côté a annoncé en clair, dans la poignée de main, l'index que l'autre écrira. Le relais retient `(expéditeur, index)` pendant 4 minutes, 8 au plus par sens. Un index déjà pris n'est jamais repris par un autre : un ami ne peut pas détourner le trafic d'un autre.

## Qui voit qui

Des **paires** de clés, et rien d'autre. Un relais peut ainsi servir à plusieurs cercles d'amis qui ne se voient pas, sans qu'il connaisse de groupes : les groupes et les autorisations restent sur chaque PC.

Le relais n'a aucune adresse sur le lien, et les règles du pare-feu de Loquet ne le connaissent pas. Piraté, il peut couper la liaison, et savoir qui parle à qui, quand et combien. C'est tout.

## Ce qu'un inconnu peut en tirer

Rien. Sans clé permise, un paquet n'a pas de réponse, sauf celle que WireGuard prévoit en cas d'afflux (64 octets pour 148 reçus) : elle oblige à prouver son adresse avant tout calcul coûteux. Vers une adresse où rien n'est prouvé, le relais n'envoie jamais plus qu'il n'en a reçu. Une exception, une fois par seconde au plus : un PC permis qui apparaît à une nouvelle adresse y reçoit 148 octets, pour la prouver.

## Reprendre seul

- **Le PC change de réseau** : `loquetd` fait signe au relais dès qu'il voit le changement. Sans lui, le prochain maintien de connexion suffit (25 s au plus), ou plus tôt ce que le PC envoie à un ami.
- **Le relais redémarre** : il garde dans son dossier la dernière adresse de chaque PC et les index en cours, et recontacte lui-même les PC. Leurs connexions continuent sans nouvelle poignée de main.

## Options écartées

- **Un port UDP par paire** : plus simple, mais des dizaines de ports à ouvrir.
- **Un programme sur le trajet, côté PC** : une copie de plus par paquet, et du code qui lit le réseau en root.
- **Un serveur WireGuard ordinaire** : il déchiffre tout, et doit donc être de confiance.
- **Connexion directe à travers les box** : Tailscale le fait déjà.

`boringtun` fournit la session entre un PC et le relais. Le reste du relais n'a pas de chiffrement à lui, seulement le calcul de `mac1`.

## Mesures

| | |
|---|---|
| Image | 0,5 Mo à télécharger, 1,4 Mo sur le disque |
| Mémoire | 1 Mo au repos, moins de 3 Mo en charge (32 Mo permis) |
| Débit du relais seul, sur un cœur (i7-1260P) | 1,1 Gbit/s, 97 000 paquets par seconde |
| Débit entre deux PC, dans les machines virtuelles du test | 150 Mbit/s |
| Joignable après un changement de réseau | 2 s, ou 25 s sans `loquetd` |
| Joignable après un redémarrage du relais, même brutal | moins d'une seconde |

## Limites

- Tout passe par le serveur : son débit et sa distance comptent.
- Un ami peut essayer de saturer un autre de poignées de main, dans la limite d'une par seconde.
- Quelqu'un qui connaît la clé d'un PC, et l'adresse et le port d'où parle son ami, peut écrire de fausses premières poignées de main à sa place. Le relais ne peut pas les reconnaître, seul le destinataire le peut : tant que cela dure, une nouvelle session entre ces deux PC peut ne pas s'établir. Rien n'est lu, et leurs autres amis n'en souffrent pas.
- Un nom de domaine n'est cherché qu'au démarrage du lien, comme pour les autres liens. Si le relais change d'adresse, redémarre le lien.
- Un PC oublié par le relais, puis permis à nouveau, garde un moment son ancienne session : il revient en trois minutes au plus, ou dès que son lien redémarre.
- Perdre le dossier du relais, c'est perdre sa clé : tous les liens sont alors à refaire.
