# Mes PC suit le compte Tailscale

Tout appareil du compte Tailscale du propriétaire entre automatiquement dans Mes PC, où tout est ouvert. On évite ainsi de tenir une liste à la main sur chaque machine. Les appareils partagés par un autre compte en sont exclus.

En contrepartie, la sécurité de Mes PC repose sur celle du compte Tailscale : quiconque en prend le contrôle peut y ajouter une machine et accéder à tout, y compris pendant une coupure d'urgence.

## Options écartées

- **Liste d'appareils validés à la main** : résiste au vol du compte Tailscale, mais demande une étape sur chaque PC pour chaque nouvelle machine.

## Ce que Loquet retient de `tailscaled`

Un appareil est à nous s'il a le même numéro de compte et les mêmes étiquettes (`tags`) que ce PC, et s'il n'est partagé ni par un autre compte, ni avec lui. Dans le doute, il est exclu : un appareil étiqueté n'appartient plus à un compte.

La liste est suivie par un petit service (`loquet-own-devices`), abonné aux changements de `tailscaled`. Il laisse `loquetd` s'arrêter quand il est inactif, et suit un retrait tout de suite, ce qu'un minuteur ne ferait pas. Sans nouvelles de `tailscaled`, la dernière liste reste en place ; au démarrage, elle est chargée avec le pare-feu.

## Limites

- Ce PC ne transmet rien venant de Tailscale, même pour Mes PC, sauf vers un port publié par Docker : ni réseau local, ni nœud de sortie. Il ne peut pas non plus passer par le nœud de sortie ou le réseau local d'un autre appareil.
- `tailscale ssh`, `serve`, `funnel` et Taildrop sont servis par `tailscaled` lui-même, avant le pare-feu. Loquet ne les voit pas : seules les règles du compte Tailscale les limitent.
