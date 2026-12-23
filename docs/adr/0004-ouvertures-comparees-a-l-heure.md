# Une ouverture expire en comparant l'heure, pas par un minuteur du noyau

Chaque règle d'une ouverture porte son échéance (`meta time < …`), que le noyau compare à l'heure à chaque paquet. L'expiration ne dépend donc d'aucun programme, le temps de veille compte, et un rechargement du pare-feu n'a aucun temps restant à recalculer.

L'heure peut être réglée. `loquetd` garde donc l'échéance sur une horloge qui part du démarrage et compte la veille, et refait les règles quand l'heure change (`loquet-refresh.timer`).

## Options écartées

- **Éléments nftables à durée limitée** : leur minuteur s'arrête pendant la veille, et il faudrait remettre le temps restant après chaque rechargement du pare-feu.
- **Minuteur systemd qui ferme l'accès** : l'accès resterait ouvert si le programme qui ferme échoue.

## Conséquences

Si l'heure est reculée et que `loquet-refresh` échoue, l'ouverture dure d'autant plus longtemps.

Les règles des groupes permanents sont écrites par `loquetd` pendant la compilation du système, avec le même code que celles des ouvertures. Les deux ne peuvent pas se contredire.
