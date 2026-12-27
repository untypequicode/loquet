# Un téléphone sans relais, à partir du fichier de sa box

Une box ou un serveur WireGuard donne à chaque appareil son fichier de configuration. Celui d'un téléphone fait passer tout Internet et change le DNS : l'application Loquet le refuse, à raison (ADR 15). Loquet le lit donc sur le PC, et montre un QR code réduit à ce seul PC.

## Décisions

- **Une seule entrée** dans l'interface, « Ajouter un téléphone », puis deux voies : « Avec le fichier de ma box ou d'un serveur », ou « Par mon relais » (ADR 13). S'il n'y en a qu'une de possible, la question n'est pas posée.
- **Le lien est trouvé d'après le fichier**, par la clé du serveur. On ne remplit que le fichier et la personne. L'appareil et le groupe sont proposés, et se corrigent.
- **Le groupe proposé** est le seul qui passe par ce lien. S'il n'y en a aucun, un nouveau, fermé, au nom du lien. S'il y en a plusieurs, il faut choisir.
- **Rien ne s'ouvre** : l'interface dit seulement comment autoriser, puis ouvrir.
- **Le fichier d'origine** contient encore la clé. Loquet propose de le supprimer, et le garde par défaut : il faut le relire si le QR code n'a pas été lu.
- **La commande** `loquet phone <membre> <fichier>` fait la même chose.

## Où passe la clé privée

Comme dans l'ADR 13 : `loquet` la lit, sans droits, et ne donne à `loquetd` que sa partie publique, celle du serveur et l'adresse. Elle n'est écrite nulle part. Le QR code est seul à l'écran, puis disparaît.

`loquetd` ajoute le membre, son groupe et l'appareil en une seule demande, avec un seul mot de passe. Rien n'est demandé à la box, qui connaît déjà cette clé.

## Ce que garde le QR code

La clé, l'adresse, le serveur, et l'adresse de ce PC en `/32`. Ni le DNS, ni le reste de `AllowedIPs`. La première ligne est celle de l'ADR 15. `src/bin/loquet/phone_file.conf` est ce qu'écrit Loquet, et ce que relit le test de l'application Android : les deux ne peuvent pas diverger.

## Ce qui est refusé

- Le fichier d'un autre serveur : une clé publique que n'a aucun lien.
- Celui de ce PC, reconnu à son adresse ou à sa clé.
- Une adresse déjà prise par un autre appareil.
- Ce que l'application refuserait : plusieurs adresses, ou une adresse dont les deux premiers nombres ne sont pas ceux de ce PC.

Refaire la demande pour le même appareil ne change rien, et remontre le QR code.

## Options écartées

- **Assouplir l'application** : une config qui prend tout Internet est ce qu'elle doit refuser d'un QR code.
- **Créer la clé du téléphone sur la box** : chaque marque a sa façon de faire, et il faudrait le mot de passe de la box.
- **Importer le fichier comme un lien** : ce serait celui du téléphone, sur ce PC.

## Limites

- La box doit laisser passer les échanges entre ses propres appareils.
- La clé publique de ce PC n'est retenue que depuis cette version. Pour un lien importé avant, ou déclaré dans NixOS, elle n'est comparée que si le lien est démarré. L'adresse l'est toujours.
- Sans Loquet sur le téléphone, celui qui a le fichier d'origine garde un accès à la box. Le retirer de Loquet ne l'y retire pas.
