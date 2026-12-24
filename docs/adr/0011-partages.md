# Un partage est un petit serveur du compte, et une ouverture qui ne sert qu'à lui

Montrer une page ou donner un dossier demandait de lancer un serveur web, d'ouvrir son port, puis de penser à l'arrêter. `loquet share <chemin> --with <qui>` fait les trois, pour 2 h par défaut.

Deux programmes, avec chacun son travail :

- **Le serveur** (`loquet share-server`) lit et envoie. Il tourne sous le compte du propriétaire, jamais en root, dans un service systemd à lui. Il survit à l'interface et au terminal.
- **`loquetd`** décide qui peut le joindre, et jusqu'à quand. Il ne lit jamais ce qui est partagé.

Aucun ne survit à l'autre. Si le serveur s'arrête, même brutalement, systemd le dit à `loquetd`, qui ferme l'accès. Si le partage finit, le serveur le voit et s'arrête.

## Qui peut le joindre

Un partage ouvre un seul port, entre 8000 et 8999, à ses seuls destinataires : un membre, un groupe, ou Mes PC. Sa règle porte son échéance, comme celles des ouvertures (ADR 4).

Un groupe permanent peut déjà ouvrir ces ports à tous ses membres. Les règles des partages passent donc **avant** les autorisations : les destinataires entrent, puis plus personne sur ce port. Le réseau local n'entre pas non plus, même par l'adresse du lien, et même si le pare-feu du système ouvre ce port.

Le serveur vérifie aussi l'adresse de chacun. Pour Mes PC, où tout est ouvert, c'est lui seul qui refuse les machines à qui le partage n'est pas destiné.

**Pas de mot de passe** : n'importe quel programme du compte peut déjà ouvrir un port qui n'est pas sensible. `loquetd` vérifie seulement que c'est bien ce compte, et lui seul, qui écoute sur ce port. Le port d'un accès sensible est refusé.

**Fermer un groupe**, ou un membre, arrête les partages faits avec lui, comme ses ouvertures. Le retirer aussi.

**Coupure d'urgence** : elle coupe l'accès, pas le serveur. Le partage reprend quand elle est levée, s'il n'est pas fini. Il ne donne pas plus qu'avant la coupure, et la lever demande le mot de passe. Un partage avec Mes PC continue, comme le reste de Mes PC.

## Le port n'est jamais à un autre

Entre la mort du serveur et la fermeture de l'accès, un autre programme pourrait prendre le port, et recevoir les destinataires. systemd garde donc une copie du socket jusqu'à ce que l'accès soit fermé. Dans l'autre sens, quand un partage est arrêté, son port reste fermé à tous tant que le serveur n'a pas fini.

## Ne pas sortir du dossier

Chaque fichier est ouvert à partir du dossier partagé, avec `openat2` : le noyau refuse d'en sortir, et de suivre un lien symbolique, même changé au dernier moment. Seuls les fichiers et les dossiers ordinaires sont servis. Ce qui est caché n'est ni servi, ni listé, à aucune profondeur.

Loquet refuse aussi de partager la racine, un dossier personnel entier, un dossier caché ou un dossier du système. Un lien symbolique choisi exprès est suivi une seule fois, et le vrai chemin est montré.

Le serveur reçoit le fichier ou le dossier déjà ouvert. Son service ne voit ni le dossier personnel, ni le bus de la session : seulement le programme lui-même, et le socket de `loquetd`.

## Une page piégée chez l'ami

Un site malveillant, ouvert dans le navigateur d'un destinataire, peut lui faire demander une adresse du partage. Il ne doit pas pouvoir lire la réponse :

- aucun en-tête n'autorise un autre site à lire ou à montrer ce contenu ;
- un nom de domaine que Loquet ne connaît pas est refusé. Sans cela, un site pourrait faire mener son propre nom à ce PC. Restent les adresses, les noms sans point et ceux de Tailscale.

## Options écartées

- **Un serveur existant** (`python -m http.server`, Caddy) : il suit les liens symboliques ou montre les fichiers cachés, et ne sait rien des destinataires.
- **Le serveur dans `loquetd`** : du code root qui lit le réseau et les fichiers du propriétaire.
- **Le serveur dans l'interface** : la fermer arrêterait les téléchargements.
- **HTTPS et mot de passe** : le lien chiffre déjà, et seuls les destinataires passent.
- **Donner son chemin au service** : systemd devrait le rendre visible, et un fichier changé entre-temps serait partagé à sa place.

## Limites

- **Déconnexion** : le partage s'arrête avec la dernière session du compte, sauf si le compte garde ses services (`linger`).
- **Un fichier partagé seul** est celui de ce moment-là. Beaucoup d'éditeurs ne modifient pas un fichier, ils le remplacent : le partage dit alors que le fichier a été remplacé. Partager son dossier évite cela.
- **Le nom de ce PC** chez l'ami est choisi par l'ami : l'adresse donnée avec le nom de ce PC ne marche que s'il a gardé le même. L'autre marche toujours.
- **Mes PC** : à la fin d'un partage, seul l'arrêt du serveur coupe un téléchargement, car leurs règles ne changent jamais.
- **systemd du compte tué brutalement** : personne ne prévient `loquetd`. L'accès se ferme à la prochaine demande qu'il reçoit, ou à l'échéance.
- **Noms** qui ne sont pas en UTF-8 : ils ne sont ni servis, ni listés.
- **Ce qui est déjà téléchargé** le reste.
