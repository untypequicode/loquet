# L'interface fait tout ce que fait la commande

Quelqu'un qui débute ouvre `loquet` et choisit dans des menus. Le renvoyer à la ligne de commande pour rejoindre un relais ou inviter un ami le perd. Tout ce que fait la commande se fait donc aussi dans l'interface, avec les mêmes demandes à `loquetd`, les mêmes mots de passe et les mêmes refus. L'ADR 1 ne change pas : l'interface reste sans droits.

Une nouvelle commande arrive avec son écran, dans la même PR.

## Des menus plutôt que des touches

Les relais ont leur page, à côté des liens. Le reste est dans les menus de `a`, `m` et `s`, avec le relais, le groupe et le membre affichés choisis d'avance. Aucune touche n'est ajoutée.

## Attendre un relais

Il peut mettre une minute à répondre, ou ne jamais le faire. L'attente a son propre fil : l'horloge avance, et `!` coupe toujours tout de suite. Le code est celui de la commande (`relay::follow`).

- **Inviter ou ajouter un téléphone** : Échap annule l'invitation, comme le silence du relais. Un code qui arriverait ensuite n'aurait personne pour le lire. Si le téléphone était déjà ajouté, son QR code s'affiche quand même.
- **Rejoindre** : Échap annule, Entrée laisse `loquetd` finir seul. `RelayCancel` accepte pour cela le numéro d'une invitation reçue.

## Montrer un secret

Le code d'une invitation et le QR code d'un téléphone sont seuls à l'écran, et disparaissent quand on les ferme. Ils ne sont ni dans l'historique du terminal, ni dans un journal, ni dans un fichier.

Le code est sans cadre, et écrit d'un seul trait que le terminal coupe lui-même : la souris le copie alors sans retour à la ligne au milieu. À l'inverse, l'interface accepte un code collé en plusieurs lignes.

## Écrire dans un fichier

Le code NixOS d'un groupe va dans un nouveau fichier. L'interface n'en remplace jamais un.

## Ce qui reste à la commande

- `--json`, les codes de retour, `--help` et `--version` : pour des scripts, ou sans objet ici.
- La config d'un téléphone écrite en texte, pour un PC sous Windows : elle contient une clé, et l'interface n'écrit aucun secret sur le disque.

## Options écartées

- **Mettre le code dans le presse-papiers** (OSC 52) : beaucoup de bureaux en gardent l'historique dans un fichier, et rien ne dit à Loquet si la copie a marché.
- **Rendre le terminal pour montrer le code**, comme pour le mot de passe : il resterait dans son historique.
