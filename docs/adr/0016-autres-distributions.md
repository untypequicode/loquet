# Debian, Ubuntu, Fedora et Arch, à partir du module NixOS

Loquet s'installe aussi avec un `.deb`, un `.rpm` ou un paquet Arch. `nix build .#linux-packages` construit les trois.

## Une seule source

Les unités systemd et la table nftables des paquets sont tirées du module NixOS (`nix/linux-packages.nix`), évalué sans rien déclarer. Seuls les chemins et le nom du service du pare-feu changent. Il n'y a donc pas deux copies des mêmes règles, et une correction dans le module vaut partout. Si une adaptation ne trouve plus ce qu'elle doit changer, la construction échoue.

Le programme est compilé sans aucune bibliothèque : le même va à toutes les distributions.

## La garde

Sous NixOS, le pare-feu ne remplace que ses propres tables. Ailleurs, n'importe quel programme peut faire `flush ruleset`, à commencer par le `nftables.service` de Debian et sa configuration d'origine. La table de Loquet disparaît alors, et les liens restent, ouverts à tout.

La table de Loquet pose donc une marque sur ce qu'elle a examiné. Une seconde table, `loquet_guard`, bloque sur les liens tout ce qui ne la porte pas. Le noyau la réserve au programme qui l'a chargée (`flags owner`) : personne d'autre ne peut la vider ni la supprimer. Elle s'en va avec ce programme, et systemd arrête alors les liens.

Un second service, réveillé par le noyau à chaque changement de nftables, remet la table de Loquet. En attendant, les liens sont coupés, pas ouverts.

C'est le seul programme de Loquet qui reste en marche, avec le `nft` qu'il pilote. NixOS n'en a pas besoin, et n'a pas changé.

## `/etc/hosts`

Il appartient au propriétaire. Les noms simples y sont recopiés entre deux repères, et la désinstallation les retire. Le reste n'est jamais touché.

## Les autres pare-feu

Loquet n'ajoute rien dans ufw ni dans firewalld. S'ils sont actifs, ils bloquent les liens jusqu'à ce que le propriétaire les y autorise : une règle, donnée à l'installation. Le `nftables.conf` d'Arch, s'il est activé, bloque aussi toute entrée. La table de Loquet décide ensuite, comme sous NixOS.

## Options écartées

- **AppImage** : le service root, ses unités et son pare-feu doivent être installés. Il ne resterait que la commande, qui ne sert à rien sans eux.
- **Remettre la table sans garde** : il restait 30 à 55 ms où un membre atteignait tout, y compris SSH.
- **Modifier le `nftables.service` de la distribution** : un `nft flush ruleset` tapé à la main passerait à côté.
- **Des unités écrites à la main pour chaque distribution** : deux copies de règles de sécurité finissent par se contredire.
- **Windows** : pare-feu, service et échanges locaux seraient à réécrire.

## Limites

- Ni tunnel complet (`loquet vpn` le dit et ne change rien), ni Mes PC, ni groupes et liens déclarés, ni page des membres, ni icône lancée toute seule.
- Tailscale n'y est pas filtré : ce qui passe par lui dépend de ses propres règles.
- Sous Ubuntu, pas de partage. AppArmor y interdit au systemd du compte de créer un espace de comptes, dont dépend le bac à sable du serveur. `loquet share` le dit et s'arrête : mieux vaut aucun partage qu'un partage sans bac à sable.
- Sous Fedora, le paquet ajoute un petit module SELinux (`packaging/loquet.cil`), qui laisse systemd ouvrir les sockets de suivi du réseau et de nftables.
- systemd 255 et nftables 1.0.9 au moins : ni Debian 12, ni Ubuntu 22.04.
- `packaging/test.sh` essaie les paquets dans les images officielles, avec du vrai trafic. Il lui faut Internet : il est à part des tests de `nix flake check`.
