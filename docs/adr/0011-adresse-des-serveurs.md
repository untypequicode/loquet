# Un serveur donné par son nom garde une adresse que ce PC peut joindre

Un nom mène souvent à plusieurs adresses, en IPv4 et en IPv6. WireGuard n'en garde qu'une, trouvée au démarrage du lien. Elle peut ne plus servir ensuite : un tunnel complet sans IPv6 la bloque, le café n'a pas d'IPv6, ou le serveur a déménagé. Le lien restait alors mort jusqu'à son redémarrage.

Loquet suit donc cette adresse, pour un relais comme pour un serveur ordinaire. Un lien donné par une adresse ne change jamais.

## Quand la changer

- **Aucun chemin n'y mène** : le noyau le dit, et le blocage du tunnel complet compte aussi. Loquet passe tout de suite à la première adresse du nom qui a un chemin.
- **Le serveur ne répond plus** : après une dizaine de secondes sans réponse à ce qui est envoyé, ou une clé trop vieille, le nom est cherché à nouveau et ses autres adresses sont essayées, une fois chacune.
- **Sinon, jamais.** Une adresse qui marche reste, même si une autre est revenue, et même si le serveur l'a donnée lui-même en se déplaçant (ADR 7).

Les échanges en cours continuent : les clés ne changent pas, et le serveur apprend aussitôt la nouvelle adresse de ce PC. Derrière un relais, tous les appareils changent d'adresse avec lui, d'un coup.

## Qui fait quoi

- **`loquet-servers`** décide. Il est lancé par un changement de réseau, un réveil, `loquet vpn` ou une minuterie, et vit quelques secondes.
- **`loquet-resolver`** cherche un nom, avec le DNS du système. C'est le seul qui lit ce qu'envoie le DNS : il n'a aucun droit, son propre compte, et s'arrête après une réponse.
- **`loquetd`** change l'adresse, sans jamais chercher un nom : un DNS muet ne retarde ni une ouverture, ni une coupure d'urgence. Pendant un tunnel complet, il laisse passer la nouvelle adresse avant le premier paquet.

Les adresses déjà trouvées sont gardées jusqu'au redémarrage du PC : quand le réseau change, le DNS n'est souvent pas encore là. Pendant un tunnel complet, les questions partent dans le tunnel, comme toutes les autres (ADR 10).

## La minuterie

WireGuard ne dit jamais que son serveur est tombé. Toutes les deux minutes, tant qu'un lien donné par un nom est en marche, Loquet regarde donc depuis quand le serveur a répondu : quelques millisecondes, sans rien envoyer. Sans un tel lien, la minuterie s'arrête. Pour un serveur qui ne répond nulle part, les recherches s'espacent jusqu'à une par heure, et reprennent au prochain changement de réseau.

## Options écartées

- **Redémarrer le lien** : toutes ses connexions seraient coupées, et le nom cherché avant même que le DNS réponde.
- **Un programme qui reste en marche** : de la mémoire prise en permanence, pour quelques changements par jour.
- **Préférer toujours l'IPv4** : certains réseaux n'ont que l'IPv6.

## Mesures

Dans les machines virtuelles, un téléchargement entre deux PC reliés par le relais reprend en 3 s quand un tunnel sans IPv6 s'allume ou s'éteint, et en 4 s quand le PC passe sur un réseau sans IPv6. Ces temps comprennent ceux de la mesure. Un serveur qui déménage est retrouvé en moins de cinq minutes. `loquet-servers` prend moins de 3 Mo pendant ces secondes, et rien ensuite.

## Limites

- **Serveur qui déménage sans que rien ne change ici** : il faut deux à six minutes pour s'en apercevoir.
- **Serveur du tunnel complet**, et ceux des liens dont il dépend : leur adresse est figée tant qu'il dure (ADR 10).
- **Une famille annoncée par la box, mais qui ne mène nulle part** : Loquet ne s'en aperçoit que quand ce PC envoie quelque chose, ou au bout de quelques minutes.
