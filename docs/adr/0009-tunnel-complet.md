# Tout Internet peut passer par un lien, et rien ne passe alors à côté

Un lien a deux usages, avec la même interface, la même clé et le même serveur. D'habitude, seules les adresses des membres y passent. Pendant un **tunnel complet** (`loquet vpn on`), tout Internet y passe aussi. Allumer ou éteindre le tunnel ne recrée pas le lien : les connexions des membres et de Mes PC continuent.

Il y a au plus un tunnel complet à la fois. Il dure jusqu'à `loquet vpn off` ou au redémarrage, sans durée. Il ne demande pas de mot de passe : le serveur a été choisi à l'import, ou dans la config NixOS. Il suit l'état d'un lien avant lui : un lien arrêté le redevient.

## Comment

- **Routes** : une table à part, et des règles à la manière de `wg-quick`. Le trafic chiffré porte une marque qui le fait passer à côté. Ces règles passent avant celles de Tailscale, dont le trafic chiffré suit donc le tunnel.
- **Blocage** : des règles du pare-feu refusent tout le reste, et la table refuse ce que le lien ne prend pas. L'un tient quand le lien a disparu ou que `loquetd` est arrêté, l'autre même quand le pare-feu est arrêté.
- **Passer d'un serveur à l'autre** : le nouveau lien démarre à travers l'ancien, puis prend sa place d'un coup. Rien n'est débloqué entre les deux.
- **DNS** : celui du lien, réglé dans systemd-resolved ou resolvconf. Toute question vers un port 53 part dans le tunnel, même pour une adresse du réseau local. Le nom du serveur du tunnel est gardé dans le fichier des hôtes (ADR 5) : le DNS ne peut plus servir à le retrouver.
- **Sans IPv6** : si le lien n'en a pas, elle est bloquée vers Internet.

Un petit service (`loquet-full-tunnel`) tourne pendant le tunnel. Il tient le DNS et voit si le serveur répond, ce que WireGuard ne dit pas. Il ne bloque et n'ouvre rien : s'il s'arrête, le blocage reste.

## Quand le tunnel tombe

`onFailure = "block"` garde Internet bloqué jusqu'à son retour. `"direct"` le laisse passer à côté dès que le serveur ne répond plus, en général en moins d'une minute, et le reprend quand il revient. `status` dit lequel des deux est en cours.

## Ce qu'il n'ouvre pas

Le tunnel est une sortie, pas un accès. N'y entrent que les réponses à ce que ce PC et ses conteneurs ont demandé. Les adresses des membres restent aux groupes : fermer un groupe les bloque, même si tout Internet passe par leur lien.

La coupure d'urgence coupe donc les membres, mais ni le tunnel ni son blocage. La lever ne doit pas non plus faire passer Internet en direct.

## Réseau local

Il reste joignable par défaut (`allowLan`), sauf son serveur DNS. Seulement les réseaux où ce PC est branché, et seulement s'ils ont des adresses privées : une box malveillante pourrait annoncer des adresses d'Internet comme locales, ou des routes vers elles, pour les faire passer à côté. Sans réseau local, le DHCP marche encore.

## Loin d'un réseau connu

`startAwayFrom` démarre un lien partout sauf sur un réseau, reconnu à l'adresse IP **et** à l'adresse MAC de sa passerelle. Il remplace `autoStart`, et NixOS refuse les deux ensemble. Loquet sait donc parfois où est ce PC, ce que l'ADR 7 excluait, mais seulement si on le lui a dit.

Tout part des messages du noyau, que systemd écoute déjà pour Loquet, et du réveil : aucun gestionnaire de réseau n'est nécessaire et rien ne tourne entre deux changements. La passerelle n'est questionnée que si son adresse IP est la bonne, par une question ARP plutôt qu'un ping : aucune box n'y est sourde. Sans réseau, rien ne change. Un lien qui porte tout Internet n'est jamais arrêté.

## Options écartées

- **`wg-quick` à côté** : deux interfaces avec la même clé se volent les réponses du serveur, et ses règles contredisent celles de Loquet.
- **Une deuxième interface pour le tunnel** : changer d'interface coupe les connexions des membres.
- **Bloquer par les routes seules** : un programme peut choisir son interface, et passer à côté.
- **Un minuteur qui vérifie où est ce PC** : il réveillerait le PC sans raison.

## Limites

- **Connexions vers Internet** : celles d'avant s'arrêtent quand le tunnel s'allume ou s'éteint. Leur adresse n'est plus la bonne.
- **Réseau local aux adresses publiques** : comme sur certains campus, ou en IPv6. Il est bloqué pendant le tunnel.
- **Port ouvert sur Internet** : ce que ce PC sert à Internet par sa box ne répond plus pendant le tunnel. Un lien où il attend l'autre bout (`listenPort`) continue, à côté du tunnel.
- **Serveur qui change d'adresse** : un serveur donné par son nom garde pendant le tunnel l'adresse trouvée au début. L'éteindre et redémarrer le lien suffit.
- **Conteneurs** : ceux qui sont derrière un pont, comme ceux de Docker. Les autres, et une machine qui utiliserait ce PC comme passerelle, sont bloqués.
- **Retirer Loquet de la config** pendant un tunnel laisse Internet bloqué jusqu'au redémarrage : éteins d'abord le tunnel.
- **Ce que `tailscaled` demande lui-même** passe par le tunnel, et est donc bloqué avec lui.
