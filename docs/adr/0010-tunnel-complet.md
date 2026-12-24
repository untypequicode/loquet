# Tout Internet peut passer par un lien, et rien ne passe alors à côté

Un lien a deux usages, avec la même interface, la même clé et le même serveur. D'habitude, seules les adresses des membres y passent. Pendant un **tunnel complet** (`loquet vpn on`), tout Internet y passe aussi. Allumer ou éteindre le tunnel ne recrée pas le lien : les connexions des membres et de Mes PC continuent.

Il y a au plus un tunnel complet à la fois. Il dure jusqu'à `loquet vpn off` ou au redémarrage, sans durée. Un lien arrêté avant lui le redevient ensuite.

**Mot de passe** : un lien de NixOS n'en demande jamais, car sa config a déjà demandé les droits root. Un lien importé le demande la première fois, puis plus jamais, jusqu'à ce qu'il soit retiré ou remplacé. N'importe quel programme du compte peut importer un lien : sans cela, il pourrait envoyer tout le trafic chez quelqu'un d'autre.

Un **relais** (ADR 8) ne peut pas servir de tunnel complet : il ne transmet que d'un PC à l'autre. Pendant un tunnel sur un autre lien, le trafic chiffré vers le relais passe par ce tunnel, et ses membres restent joints.

## Comment

- **Routes** : une table à part, et des règles à la manière de `wg-quick`. Le trafic chiffré porte une marque qui le fait passer à côté. Ces règles passent avant celles de Tailscale, dont le trafic chiffré suit donc le tunnel. Les adresses de Tailscale passent avant le réseau local, et sont refusées sur toute autre interface : une box ne peut pas se faire passer pour un appareil de Mes PC.
- **Blocage** : une table du pare-feu à part (`loquet_barrier`) refuse tout le reste, et la table de routes refuse ce que le lien ne prend pas. Les deux tiennent quand le lien a disparu, que `loquetd` est arrêté, ou que `nftables.service` est rechargé ou arrêté.
- **Passer d'un serveur à l'autre** : le nouveau lien démarre à travers l'ancien, puis prend sa place d'un coup. Rien n'est débloqué entre les deux.
- **DNS** : celui du lien, réglé dans systemd-resolved ou resolvconf. Toute question vers un port 53 part dans le tunnel, même pour une adresse du réseau local. Les domaines propres aux autres réseaux y passent aussi : systemd-resolved les enverrait sinon à leur serveur, qui est bloqué. Seul celui de Tailscale répond encore, par sa propre interface. Le nom du serveur du tunnel est gardé dans le fichier des hôtes (ADR 5) : le DNS ne peut plus servir à le retrouver.
- **Sans IPv6** : si le lien n'en a pas, elle est bloquée vers Internet.

Un petit service (`loquet-full-tunnel`) tourne pendant le tunnel. Il tient le DNS et voit si le serveur répond, ce que WireGuard ne dit pas. Il ne bloque et n'ouvre rien : s'il s'arrête, le blocage reste.

## Quand le tunnel tombe

`onFailure = "block"` garde Internet bloqué jusqu'à son retour. `"direct"` le laisse passer à côté dès que le serveur ne répond plus, en général en moins d'une minute, et le reprend quand il revient. `status` dit lequel des deux est en cours.

## Ce qu'il n'ouvre pas

Le tunnel est une sortie, pas un accès. N'y entrent que les réponses à ce que ce PC et ses conteneurs ont demandé. Les adresses des membres restent aux groupes : fermer un groupe les bloque, même si tout Internet passe par leur lien.

La coupure d'urgence coupe donc les membres, mais ni le tunnel ni son blocage. La lever ne doit pas non plus faire passer Internet en direct. Elle n'attend jamais le tunnel : `loquetd` coupe d'abord, même si une autre demande est en cours ou si le DNS ne répond plus.

## Réseau local

Il reste joignable par défaut (`allowLan`), sauf son serveur DNS. C'est le réseau de l'adresse de ce PC, s'il est privé et pas plus grand que `/16` en IPv4 ou `/64` en IPv6. Une box malveillante pourrait annoncer des adresses d'Internet comme locales, un réseau immense, ou des routes vers d'autres adresses, pour les faire passer à côté. Sans réseau local, le DHCP marche encore.

Deux réseaux ont souvent les mêmes adresses. Au café en `192.168.1.0/24`, une machine de la maison dans cette plage est alors cherchée au café. Pour l'éviter : `allowLan = false`, ou la déclarer comme appareil d'un membre du lien. Un membre l'emporte toujours, car sa route ne vise que lui.

## Loin d'un réseau connu

`startAwayFrom` démarre un lien partout sauf sur un réseau, reconnu à l'adresse IP **et** à l'adresse MAC de sa passerelle. Il remplace `autoStart`, et NixOS refuse les deux ensemble. Loquet sait donc parfois où est ce PC, ce que l'ADR 7 excluait, mais seulement si on le lui a dit.

Tout part des messages du noyau, que systemd écoute déjà pour Loquet, et du réveil : aucun gestionnaire de réseau n'est nécessaire et rien ne tourne entre deux changements. La passerelle n'est questionnée que si son adresse IP est la bonne, par une question ARP plutôt qu'un ping : aucune box n'y est sourde. Sans réseau, ou si la passerelle ne répond pas, rien ne change. Un lien qui porte tout Internet n'est jamais arrêté.

## Quand Loquet s'en va

Revenir à une version sans tunnel complet, ou retirer Loquet, laisserait Internet bloqué. Un service (`loquet-full-tunnel-removal`) ne fait rien d'autre que s'arrêter avec le module : il éteint alors le tunnel. Une mise à jour ne l'arrête pas, et à l'arrêt du PC il ne fait rien : le blocage tient jusqu'au bout.

## Options écartées

- **`wg-quick` à côté** : deux interfaces avec la même clé se volent les réponses du serveur, et ses règles contredisent celles de Loquet.
- **Une deuxième interface pour le tunnel** : changer d'interface coupe les connexions des membres.
- **Bloquer par les routes seules** : un programme peut choisir son interface, et passer à côté.
- **Un minuteur qui vérifie où est ce PC** : il réveillerait le PC sans raison.

## Limites

- **Connexions vers Internet** : celles d'avant s'arrêtent quand le tunnel s'allume ou s'éteint. Leur adresse n'est plus la bonne.
- **Réseau local aux adresses publiques** : comme sur certains campus, ou en IPv6. Il est bloqué pendant le tunnel.
- **Port ouvert sur Internet** : ce que ce PC sert à Internet par sa box ne répond plus pendant le tunnel. Un lien où il attend l'autre bout (`listenPort`) continue, à côté du tunnel.
- **Serveur du tunnel qui change d'adresse** : donné par son nom, il garde pendant le tunnel l'adresse trouvée au début, comme ceux dont il dépend. L'éteindre suffit : Loquet cherche alors la nouvelle (ADR 11). Les serveurs des autres liens suivent leur nom à travers le tunnel.
- **Conteneurs et machines virtuelles** : ceux qui sont derrière un pont propre à ce PC, comme ceux de Docker par défaut, passent par le tunnel. Reliés directement à la carte réseau (`macvlan`, `ipvlan`, ou un pont qui la contient), ils sont des machines du réseau local : leur trafic ne passe pas par ce PC, ni par le tunnel, ni par le blocage. Les autres, et une machine qui utiliserait ce PC comme passerelle, sont bloqués.
- **Portail de connexion**, comme dans un hôtel : le tunnel empêche de l'atteindre. Éteins-le, connecte-toi, puis rallume-le.
- **Réseau connu imité** : quelqu'un qui connaît l'adresse IP et l'adresse MAC de ta box peut les reprendre, et faire arrêter un lien `startAwayFrom`. Jamais un tunnel complet.
- **Pare-feu réglé pour tout vider** (`networking.nftables.flushRuleset`, comme sur les plus vieilles configurations) : le blocage disparaît le temps d'être rechargé, quelques millisecondes. Les routes bloquent encore, sauf pour un programme qui choisit son interface.
- **Ce que `tailscaled` demande lui-même** passe par le tunnel, et est donc bloqué avec lui.
