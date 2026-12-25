# Loquet

Loquet décide qui peut joindre quoi, entre ce PC et d'autres machines reliées par un réseau privé. Le terme anglais entre parenthèses est celui du code.

## Personnes et machines

**Groupe** (`Group`):
Un ensemble de **Membres** qui partagent les mêmes **Autorisations**.
_À éviter_ : réseau, équipe

**Mes PC** (`Own devices`):
Le **Groupe** toujours actif des machines du propriétaire, entre lesquelles tout est ouvert : celles de son compte Tailscale, et celles que la configuration du système déclare sur un **Lien** WireGuard. Une machine partagée par quelqu'un d'autre n'en fait jamais partie.
_À éviter_ : machines de confiance

**Groupe limité** (`Restricted group`):
Un **Groupe** éteint par défaut, où seul ce qui a une **Autorisation** peut entrer.
_À éviter_ : groupe d'amis, invités

**Groupe permanent** (`Permanent group`):
Un **Groupe limité** déclaré dans la configuration du système et actif dès le démarrage. Fermé, il le reste jusqu'à sa réouverture ou au redémarrage.

**Membre** (`Member`):
Une personne qui appartient à un ou plusieurs **Groupes**, avec un ou plusieurs **Appareils**.
_À éviter_ : ami, utilisateur, pair

**Appareil** (`Device`):
Une machine d'un **Membre**, joignable à une ou plusieurs adresses. Elle hérite des **Autorisations** de son **Membre**.
_À éviter_ : hôte, client, pair

**Appareil partagé** (`Shared device`):
Une machine d'un autre compte Tailscale, que ce PC peut joindre. Elle n'a accès à rien tant qu'elle n'est pas associée à un **Appareil** d'un **Membre**.
_À éviter_ : invité

**Appareil principal** (`Primary device`):
L'**Appareil** désigné par le nom de son **Membre**.

**Nom simple** (`Name`):
Ce qu'on tape à la place d'une adresse pour joindre un **Appareil**, sur ce PC seulement. Loquet le tire du nom de l'**Appareil** ou de son **Membre**. Il ne dit rien des **Autorisations**. Dans **Mes PC**, Tailscale donne ceux des machines de son compte.
_À éviter_ : alias, nom de domaine

## Accès

**Lien** (`Link`):
Le réseau privé par lequel on joint un **Appareil** : WireGuard ou Tailscale. Un **Lien** WireGuard mène à un serveur, à un **Relais**, ou directement à une autre machine, et peut passer dans un autre.
_À éviter_ : connexion, tunnel, invitation

**Tunnel complet** (`Full tunnel`):
L'usage d'un **Lien** par lequel passe tout Internet, en plus de ses **Membres**. Un seul à la fois, à la demande, jusqu'à ce qu'on l'arrête ou au redémarrage. C'est une sortie : il ne donne aucun accès à ce PC.
_À éviter_ : VPN (sauf dans la commande `loquet vpn`), nœud de sortie

**Blocage** (`Barrier`):
Ce qui empêche Internet de passer à côté du **Tunnel complet**, même quand il tombe. À ne pas confondre avec la **Garde** (`Guard`):
Hors de NixOS, ce qui bloque les **Liens** quand la table du pare-feu de Loquet manque, même effacée par un autre programme.
_À éviter_ : chien de garde, watchdog

**Coupure d'urgence**, qui coupe les accès.
_À éviter_ : kill switch

**Réseau connu** (`Home`):
Le réseau loin duquel un **Lien** démarre seul. Il est reconnu à l'adresse IP et à l'adresse MAC de sa passerelle.
_À éviter_ : domicile, maison

**Relais** (`Relay`):
Un petit programme sur un serveur public, par lequel passe un **Lien** quand aucun des PC n'est joignable d'Internet. Il transmet des paquets chiffrés d'un PC à l'autre sans pouvoir les lire, et n'ouvre jamais un accès.
_À éviter_ : serveur, proxy, VPN

**Paire** (`Pair`):
Deux PC que le **Relais** laisse se joindre. Hors de leurs **Paires**, les PC d'un même **Relais** ne se voient pas. Elle ne donne aucune **Autorisation**.
_À éviter_ : groupe, réseau

**Invitation** (`Invitation`):
Un code à usage unique et à durée limitée, qui fait de deux personnes les **Membres** l'une de l'autre à travers un **Relais**. La première vient du **Relais** lui-même, et permet d'inviter à son tour.
_À éviter_ : partage, lien

**Lien préféré** (`Preferred link`):
Le **Lien** auquel mène le nom d'un **Appareil** qui en a plusieurs. Il ne change pas ses **Autorisations**, et Loquet n'en change jamais seul.

**Service** (`Service`):
Un nom donné à un ou plusieurs ports, commun à tous les **Groupes**, comme « Minecraft ». Loquet en fournit, NixOS et le propriétaire en ajoutent.
_À éviter_ : application, port nommé

**Autorisation** (`Permission`):
Le droit, pour un **Groupe** ou un **Membre**, de joindre un **Service** ou un port dans un sens donné. Celles de plusieurs **Groupes** actifs s'additionnent.
_À éviter_ : règle, partage

**Ouverture** (`Opening`):
La période pendant laquelle un **Groupe limité**, un seul de ses **Membres** ou une seule **Autorisation** est actif, avec ou sans durée. Ouvrir un **Membre** laisse les autres bloqués. Elle ne survit pas à un redémarrage.
_À éviter_ : session, activation

**Prolongation** (`Extension`):
Du temps ajouté à une **Ouverture** en cours, sans couper ses échanges. Elle ne rouvre jamais ce qui a été fermé ou a expiré.

**Partage** (`Share`):
Un fichier ou un dossier de ce PC, servi en lecture seule à un **Membre**, un **Groupe**, **Mes PC** ou un seul d'entre eux, pour une durée. Il a sa propre **Ouverture**, sur un port que personne d'autre ne joint. Il se prolonge et s'arrête comme elle.
_À éviter_ : envoi, publication, lien

**Page des membres** (`Member page`):
Une page que ce PC sert à un **Membre** à qui quelque chose est ouvert : ses **Autorisations** et ses **Partages** du moment, avec le temps qui reste. Rien sur les autres.
_À éviter_ : portail, tableau de bord

**Accès sensible** (`Sensitive access`):
Un accès qui permettrait de prendre le contrôle du PC ou de lire ses données, comme SSH, T3 Code ou une base de données. Il est reconnu à ses ports, sous n'importe quel nom et même au milieu d'une plage. Ce que ce PC joint chez les autres n'en est jamais un.

**Coupure d'urgence** (`Lockdown`):
L'arrêt immédiat de tous les accès, sauf ceux de **Mes PC**. Elle dure jusqu'à ce que le propriétaire la lève, même après un redémarrage. Seuls les **Groupes permanents** reviennent alors, sauf ceux qui avaient été fermés, et les **Partages** qui ne sont pas finis ; les **Ouvertures** sont perdues.
_À éviter_ : panique, kill switch
