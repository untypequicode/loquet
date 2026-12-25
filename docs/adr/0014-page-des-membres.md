# Un membre voit ce qui lui est ouvert, sur une page servie par ce PC

Rien ne disait à un ami ce qu'il pouvait joindre, ni jusqu'à quand : il fallait lui écrire. Avec `services.loquet.memberPage.enable`, ce PC sert une petite page web, à `http://<son adresse>:7070`. Elle montre les partages et les ports ouverts à celui qui la demande, avec le temps qui reste. Un navigateur suffit, donc un téléphone aussi (ADR 13).

L'application Android lit la même chose à `/loquet.json`.

## Qui la joint

Seulement un membre à qui quelque chose est ouvert en ce moment, et avec la même échéance : la règle du pare-feu va avec chaque ouverture. **Un groupe fermé, ou qui ne donne rien ici, reste muet** : sa page ne répond pas, et ne dit pas que ce PC est là. La coupure d'urgence la coupe aussi.

Chacun ne voit que ses propres accès. Il apprend ce qu'il pouvait déjà trouver en essayant chaque port, le nom de ce PC, et celui des services qui lui sont ouverts. Les noms des groupes et des autres membres n'y sont jamais.

Mes PC ne l'ont pas : tout leur est ouvert.

## Désactivée par défaut

C'est un port de plus, que répond un programme à nous. Une installation qui n'en a pas besoin ne l'a pas.

## Un programme par connexion

systemd écoute, et lance `loquet member-page` pour chaque connexion : 32 à la fois, 4 par adresse, une minute au plus. Il a son propre compte, sans aucun droit, sans réseau et sans rien voir du disque. Il ne lit rien avant que `loquetd` n'ait reconnu l'adresse.

`loquetd` ne lui répond que pour cela, comme à `loquet-relay-sync` (ADR 9) : piraté, ce programme ne peut ni ouvrir, ni lire l'état des groupes. Il peut seulement demander ce que voit une autre adresse.

Le socket écoute à toutes les adresses, car celles des liens vont et viennent. Le pare-feu du système ferme ce port au réseau local, et `loquetd` ne répond de toute façon que pour l'adresse d'un membre.

La page n'a pas de script, et refuse un nom de domaine inconnu, comme les partages (ADR 12).

## Options écartées

- **Prévenir chaque PC d'une ouverture** : du code qui reçoit des messages chez tous, et rien pour un téléphone sans Loquet.
- **Une page chez le relais** : il devrait savoir qui ouvre quoi.
- **Un bouton pour demander un accès** : utile, mais ce serait la première chose qu'un membre écrit ici. À part, si le besoin se confirme.

## Limites

- Un port ouvert n'est pas toujours un service qui tourne. La page dit ce qui est permis.
- Un lien n'est donné que pour un port TCP seul qui n'est pas celui d'un service, ou qui est un port web connu.
- Une page déjà affichée reste à l'écran quand l'accès se ferme : elle ne se met simplement plus à jour.
