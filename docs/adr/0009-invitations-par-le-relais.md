# Une invitation relie deux PC sans que le relais puisse tricher

Écrire les clés à la main (ADR 8) marche, mais demande à chacun de modifier sa configuration. Une invitation est un code à usage unique : l'un le donne, l'autre le tape, et chacun a l'autre comme **Membre**, avec sa clé. Rien n'est ouvert pour autant.

## Le code

Il contient l'adresse et la clé publique du relais, la clé publique de l'invitant, son adresse, celle réservée à l'invité, une date de fin, et un secret de 128 bits. **Le relais ne voit jamais ce secret**, seulement un numéro qui en est tiré (HKDF-SHA256).

L'invité scelle sa réponse avec ce secret (XChaCha20-Poly1305), et elle est liée aux trois clés : celle du relais, celle de l'invitant et la sienne. L'invitant répond de même. Un relais piraté peut perdre ces messages, mais pas remplacer une clé, ni faire passer un message pour un autre.

Le code vaut donc une clé : celui qui l'intercepte et s'en sert le premier prend la place de l'invité. Il faut le donner par un moyen sûr. Si l'invité légitime lit que l'invitation a déjà servi, l'invitant doit retirer ce membre.

## Qui décide

- **Le premier PC** reçoit son code du serveur (`loquet-relay invite`). Il administre alors le relais.
- **Seul un administrateur** amène une clé inconnue sur le relais. Les autres peuvent se relier à un PC qui y est déjà.
- **Inviter et répondre** demandent le mot de passe, comme l'ajout d'un membre : l'autre en devient un.
- **L'usage unique et la fin** sont vérifiés deux fois : par le relais, et par `loquetd` chez l'invitant.
- Un nouvel appareil n'obtient jamais un accès sensible de lui-même : si le groupe en ouvre un à ce moment, l'arrivée attend qu'il se ferme.

Une fois sa dernière paire retirée, une clé qui n'administre pas le relais est oubliée.

Un téléphone n'y répond pas : il a sa propre commande (ADR 13).

## Comment les PC parlent au relais

Dans leur session WireGuard, par quelques messages UDP : une demande, une réponse, sans rien de plus à ouvrir. Le relais est la seule adresse autorisée pour sa clé. Le pare-feu ne laisse passer que les demandes d'un compte réservé et leurs réponses : **le relais ne peut rien demander à ce PC**. La coupure d'urgence coupe aussi ces échanges.

Une clé inconnue peut ouvrir une session avec le relais, le temps de montrer une invitation : 32 à la fois, une minute chacune. Elle n'y obtient rien d'autre.

`loquetd` ne parle toujours pas au réseau. Un service à part, `loquet-relay-sync`, porte les demandes sous ce compte, sans aucun droit. `loquetd` ne lui répond que pour cela, et vérifie chaque réponse. Il ne tourne que s'il reste quelque chose à dire : une invitation en attente, ou un membre retiré que le relais n'a pas encore oublié. Si le relais ou l'autre PC est éteint, il recommence, même après un redémarrage.

## Les adresses

Le relais les donne, dans un réseau `10.x.0.0/16` tiré au hasard au premier démarrage, ou choisi avec `LOQUET_RELAY_NETWORK`. Il les réserve avec l'invitation, donc elles sont dans le code. `loquetd` ne lui fait pas confiance pour autant : il refuse une adresse hors de ce réseau, déjà à un autre appareil, ou qui sert ailleurs, comme celle d'une machine du réseau local ou du serveur DNS. Si le réseau change ensuite, une telle adresse est désactivée tant que le conflit dure, y compris celle du relais. Un invité inconnu du relais doit prendre celle qui lui était réservée.

## Les noms

Un nom venu d'un autre PC ne désigne jamais quelqu'un déjà là, et ne prend jamais seul un nom simple comme `nas` ou `wpad`. L'invitant devient un nouveau membre, `relais-<son PC>`, sauf si le propriétaire donne lui-même un nom avec `--member`. Un appareil reçu porte le nom de son membre devant le sien.

## Options écartées

- **Le relais présente les clés aux PC** : plus simple, mais un relais piraté pourrait se placer au milieu.
- **Comptes sur le relais** : une base de données et des mots de passe de plus, pour le même résultat.
- **`loquetd` parle lui-même au relais** : du code root qui lit le réseau.

## Limites

- Donné en argument à `loquet relay join`, le code est visible des autres comptes et reste dans l'historique. Sans argument, la commande le demande.
- Jusqu'à la fin de l'invitation, son secret est en clair dans `/var/lib/loquet`, que seul root peut lire.
- Quelqu'un qui connaît la clé publique du relais peut occuper les 32 places des inconnus, et retarder une arrivée. Les PC déjà connus n'en souffrent pas.
- Une réponse arrivée après la fin de l'invitation est perdue, même si l'invité l'a envoyée à temps.
- Un PC qui a deux invitations pour un relais où il n'est pas encore les traite l'une après l'autre.
- Un lien ne se retire qu'après ses membres : sinon, le relais ne saurait jamais qu'ils sont séparés.
- La clé d'un tel lien ne quitte jamais le PC : ses groupes ne s'exportent pas vers NixOS.
