# Mes PC suit le compte Tailscale, et ce que NixOS y déclare

Tout appareil du compte Tailscale du propriétaire entre automatiquement dans Mes PC, où tout est ouvert. On évite ainsi de tenir une liste à la main sur chaque machine. Les appareils partagés par un autre compte en sont exclus.

En contrepartie, la sécurité de Mes PC repose sur celle du compte Tailscale : quiconque en prend le contrôle peut y ajouter une machine et accéder à tout, y compris pendant une coupure d'urgence.

## Par WireGuard

WireGuard ne dit pas à qui est une machine. Un appareil joint par un lien WireGuard entre donc dans Mes PC seulement si NixOS le déclare (`services.loquet.ownDevices`), avec ou sans Tailscale à côté. Loquet n'en ajoute aucun de lui-même, ni en ligne de commande : cet accès complet se décide là où l'on a déjà les droits root.

Ses règles sont chargées avec le pare-feu et rien ne les modifie ensuite. Elles ne dépendent ni de `loquetd`, ni du disque, ni de la coupure d'urgence.

Son adresse est refusée pour un membre, sur tous les liens : le membre aurait un accès complet, ou prendrait sa route. La même machine peut quand même être à un membre par une autre adresse, avec les seules autorisations de ce membre sur ce lien.

Le nom d'un appareil déclaré est un nom simple de Loquet, qui l'emporte sur celui d'un membre. Si Tailscale connaît un appareil du même nom, c'est la même machine, montrée une seule fois.

## Options écartées

- **Liste d'appareils validés à la main** : résiste au vol du compte Tailscale, mais demande une étape sur chaque PC pour chaque nouvelle machine.

## Ce que Loquet retient de `tailscaled`

Un appareil est à nous s'il a le même numéro de compte et les mêmes étiquettes (`tags`) que ce PC, et s'il n'est partagé ni par un autre compte, ni avec lui. Dans le doute, il est exclu : un appareil étiqueté n'appartient plus à un compte.

La liste est suivie par un petit service (`loquet-own-devices`), abonné aux changements de `tailscaled`. Il laisse `loquetd` s'arrêter quand il est inactif, et suit un retrait tout de suite, ce qu'un minuteur ne ferait pas. Sans nouvelles de `tailscaled`, la dernière liste reste en place ; au démarrage, elle est chargée avec le pare-feu.

## Limites

- Ce PC ne transmet rien venant de Tailscale, même pour Mes PC, sauf vers un port publié par Docker : ni réseau local, ni nœud de sortie. Il ne peut pas non plus passer par le nœud de sortie ou le réseau local d'un autre appareil.
- `tailscale ssh`, `serve`, `funnel` et Taildrop sont servis par `tailscaled` lui-même, avant le pare-feu. Loquet ne les voit pas : seules les règles du compte Tailscale les limitent.
