# Loquet

[![Le logo de Loquet : ouvre ton PC à un ami, pas à tout Internet](docs/images/banner.fr.png)](https://loquet.untypequicode.fr)

**Décide qui peut joindre quoi sur ta machine Linux, par WireGuard et Tailscale.**

**[loquet.untypequicode.fr](https://loquet.untypequicode.fr)** : la documentation, avec des schémas et des cas concrets · [English](README.md)

Tu veux montrer à un ami le site que tu développes, héberger une partie pour la soirée ou prêter un accès SSH pendant une heure, sans laisser un port ouvert pendant des mois. Avec Loquet, un groupe de personnes reçoit exactement les ports que tu as choisis, pour la durée que tu as choisie, et l'accès se referme tout seul.

![Ouvrir un groupe pour deux heures, le fermer, puis tout couper](docs/images/demo.fr.gif)

## Ce qu'il fait

- **Fermé par défaut.** Rien ne passe par tes liens privés, sauf ce qu'un groupe autorise, dans les deux sens.
- **Des ouvertures qui ont une fin.** Ouvre un groupe, un seul membre ou un seul port pour 30 minutes, 2 heures ou la durée que tu veux. À la fin, même les connexions en cours sont coupées, y compris si Loquet est arrêté. Le temps de veille compte.
- **Une coupure d'urgence.** `!` dans l'interface, ou `loquet lockdown`, coupe tous les groupes d'un coup. Elle survit à un redémarrage, jusqu'à ce que tu la lèves avec ton mot de passe.
- **Les accès sensibles sont signalés.** SSH, bases de données, bureau à distance et autres demandent ton mot de passe à chaque fois, pour 8 heures au maximum, quels que soient le nom ou la plage de ports.
- **Une réponse quand ça ne marche pas.** `loquet check bob 3000` dit si Bob peut joindre ce port et, sinon, pourquoi.
- **Donner un fichier en une commande.** `loquet share ./photos --with bob`, ou glisse le dossier dans l'interface : Bob ouvre l'adresse dans son navigateur, pendant 2 heures. Aucun serveur web à lancer, aucun port à retenir.
- **Des noms plutôt que des adresses.** `http://bob-desktop:3000` fonctionne, sur ce PC seulement.
- **Tout ton trafic par un serveur, quand tu veux.** `loquet vpn on` fait passer tout Internet par un lien WireGuard, DNS compris. Si le tunnel tombe, rien ne passe à côté.
- **Relié même si personne n'est joignable.** Un petit relais sur ton serveur, et un code à usage unique pour chaque ami. Le relais ne peut rien lire.
- **Un téléphone aussi.** Un QR code pour l'application WireGuard, et une page qui montre à chacun ce qui lui est ouvert.
- **Tes propres machines restent reliées.** Les appareils de ton compte Tailscale se joignent librement, même pendant une coupure d'urgence.

Il filtre aussi les ports publiés par Docker, te prévient par une notification 5 minutes avant la fin d'une ouverture, importe une config WireGuard existante et exporte un groupe en code Nix.

| Ouvrir un groupe | La coupure d'urgence |
|---|---|
| ![La fenêtre d'ouverture dit qui pourra joindre quoi, et jusqu'à quand](docs/images/open.fr.png) | ![Tous les groupes sont affichés comme coupés](docs/images/lockdown.fr.png) |

## Installer

### NixOS

Loquet est un module NixOS, distribué par une flake.

```nix
{
  inputs.loquet.url = "github:untypequicode/loquet";

  outputs = { nixpkgs, loquet, ... }: {
    nixosConfigurations.mon-pc = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        loquet.nixosModules.default
        {
          services.loquet = {
            enable = true;
            users = [ "alice" ]; # les comptes qui peuvent utiliser la commande `loquet`
          };
        }
      ];
    };
  };
}
```

Reconstruis le système, puis **ferme et rouvre ta session**, pour que ton compte entre dans le groupe `loquet`.

Loquet active nftables. Il refuse de compiler si l'un de ses liens est aussi dans `networking.firewall.trustedInterfaces` : un seul des deux peut décider.

### Debian, Ubuntu, Fedora, Arch

Debian 13, Ubuntu 24.04, Fedora 45 et Arch sont testés. Télécharge le paquet dans les [versions publiées](https://github.com/untypequicode/loquet/releases), à partir de la 1.3.0. Avec Nix, `nix build github:untypequicode/loquet#linux-packages` construit les trois dans `result/`. Puis :

```sh
sudo apt install ./loquet_*.deb                # Debian, Ubuntu
sudo dnf install --nogpgcheck ./loquet-*.rpm   # Fedora
sudo pacman -U ./loquet-*.pkg.tar.zst          # Arch

sudo usermod -aG loquet $USER                  # puis ferme et rouvre ta session
```

Si l'un de ces pare-feu est actif, laisse-lui passer les liens : c'est ensuite Loquet qui décide de ce qui passe.

```sh
sudo ufw allow in on lq-+
sudo firewall-cmd --permanent --zone=trusted --add-interface=lq-+ && sudo firewall-cmd --reload
```

Avec ton propre `nftables.conf`, ou celui d'Arch, la règle est `iifname "lq-*" accept` dans la chaîne `input`.

Les groupes, les ouvertures, les partages, la coupure d'urgence, les liens importés et le relais marchent comme sous NixOS. Pour l'instant, pas le tunnel complet, ni tes propres machines, ni la page des membres, ni ce qui se déclare dans NixOS, et **Loquet n'y filtre pas Tailscale**. Sous Ubuntu, `loquet share` refuse de marcher : le système interdit le bac à sable qui isole un partage du reste de tes fichiers. La désinstallation ferme d'abord les liens et garde tes groupes dans `/var/lib/loquet` ; `apt purge` les supprime.

## Utiliser

Lance `loquet` pour ouvrir l'interface : tout s'y fait au clavier, avec des menus. Tout se fait aussi en ligne de commande :

```sh
# Un lien : importe la config WireGuard qu'on t'a donnée. Sa clé est chiffrée pour
# cette machine, ses commandes sont ignorées, et son DNS ne sert qu'au tunnel complet.
loquet import ~/amis.conf

# Un groupe, ses membres et ce qu'ils peuvent joindre ici
loquet group add jeux
loquet member add jeux bob                     # demande ton mot de passe
loquet device add bob bob-desktop 10.90.0.4
loquet permission add jeux in Minecraft        # un service connu, ou : in tcp 25565

# Ce soir
loquet open jeux                               # 2 heures par défaut
loquet extend jeux --for 1h
loquet close jeux
```

`loquet status` montre tout et `loquet --help` liste les commandes. Pour les scripts, `status`, `check`, `vpn` et `share list` acceptent `--json`.

### Partager un fichier ou un dossier

```sh
loquet share ./maquette.html --with bob        # 2 heures par défaut, donne l'adresse à envoyer
loquet share ./photos --with jeux --for 1j     # un membre, un groupe, un de tes PC, ou mes-pc
loquet share list
loquet share stop
```

Dans l'interface, appuie sur `p` ou glisse le fichier dans le terminal. Seuls ceux que tu as choisis peuvent ouvrir l'adresse, avec ou sans Loquet de leur côté. C'est en lecture seule : les fichiers cachés ne sont jamais servis, et rien ne mène hors du dossier. Un dossier montre son `index.html`, ou la liste de ses fichiers, et un gros téléchargement peut reprendre.

Le partage continue quand tu fermes le terminal. Il finit à l'heure prévue, avec `share stop`, à la déconnexion ou au redémarrage, et les téléchargements en cours sont coupés. Un fichier seul que ton éditeur remplace est à partager à nouveau : partage son dossier pour continuer à le modifier.

### Ce que voit un membre

`services.loquet.memberPage.enable = true;` donne à chaque membre une page web, à `http://<adresse de ce PC>:7070` : les partages et les ports qui lui sont ouverts, avec le temps qui reste. Il ne voit que les siens. Quand plus rien ne lui est ouvert, la page ne répond plus.

### Des groupes déclarés dans NixOS

Un groupe peut aussi vivre dans ta configuration. Il est alors actif dès le démarrage et en lecture seule dans l'interface, mais tu peux toujours le fermer.

```nix
services.loquet = {
  links.wg-friends = {
    addresses = [ "10.90.0.2" ];
    privateKeyFile = config.age.secrets.wg-friends.path; # un fichier hors du Nix store
    server = {
      publicKey = "…";
      endpoint = "vpn.example.org:51820";
    };
  };

  groups.web = {
    link = "wg-friends";
    members.bob.devices.bob-desktop.addresses = [ "10.90.0.4" ];
    incoming.tcp = [ 80 443 { from = 3000; to = 3999; except = [ "T3 Code" ]; } ];
  };
};
```

`loquet export-nix jeux` écrit ce code pour un groupe créé à la main.

### Tes propres machines par WireGuard

Sans Tailscale, déclare-les toi-même. Tout est ouvert entre elles et ce PC, dans les deux sens :

```nix
services.loquet = {
  links.wg-pair = {
    addresses = [ "10.77.0.2" ];
    privateKeyFile = config.age.secrets.wg-pair.path;
    server = {
      publicKey = "…";
      endpoint = "192.168.1.20:51820";
    };
  };
  ownDevices.desktop = {
    link = "wg-pair";
    addresses = [ "10.77.0.1" ];
  };
};
```

L'autre bout peut attendre celui-ci : donne à son lien un `listenPort` et pas d'`endpoint`, et ouvre ce port UDP dans son pare-feu. Avec `autoStart = false`, Loquet ne démarre et n'arrête jamais un lien, sauf pour un tunnel complet : utilise `loquet-link-<nom>.service`.

### Tout Internet par un lien

Une config WireGuard importée suffit, sans aucun groupe :

```sh
loquet import ~/maison.conf
loquet vpn on maison
loquet vpn off
loquet vpn                                     # les liens qui peuvent le faire, et leur état
```

La première fois, un lien importé demande ton mot de passe. Les membres et tes propres machines gardent leurs connexions. Le tunnel ne laisse entrer personne, dure jusqu'à `vpn off` ou au redémarrage, et bloque Internet s'il tombe. L'IPv6 est bloquée aussi si le lien n'en a pas. La coupure d'urgence n'y touche pas. Sur un réseau avec une page de connexion, éteins-le, connecte-toi, puis rallume-le.

Dans NixOS, un lien peut aussi démarrer seul loin d'un réseau connu, reconnu à l'adresse IP et à l'adresse MAC de sa box :

```nix
services.loquet.links.wg-home = {
  addresses = [ "10.90.0.2" ];
  privateKeyFile = config.age.secrets.wg-home.path;
  server = {
    publicKey = "…";
    endpoint = "vpn.example.org:51820";
  };
  fullTunnel = {
    allow = true;
    dns = [ "10.90.0.1" ];
    # allowLan = false;       coupe aussi le réseau local
    # onFailure = "direct";   passe en direct si le tunnel tombe
  };
  # Démarre ce lien partout, sauf sur ce réseau.
  startAwayFrom = {
    gateway = "192.168.1.254";
    mac = "00:00:5e:00:53:01";
  };
};
```

### Sans aucune machine joignable : le relais

Si personne n'est joignable d'Internet, un petit relais sur n'importe quel serveur avec une adresse publique transmet les paquets d'un PC à l'autre. WireGuard chiffre toujours d'un PC à l'autre : le relais ne peut rien lire, et chaque PC décide seul de ce qu'il ouvre. Il lui faut Docker, un port UDP et environ 1 Mo de mémoire. Sur le serveur :

```sh
git clone https://github.com/untypequicode/loquet
cd loquet/relay
echo LOQUET_RELAY_ENDPOINT=relay.example.org > .env  # le nom ou l'adresse de ce serveur
docker compose up -d                                 # port UDP 51877
docker compose exec loquet-relay loquet-relay invite # un code pour ton PC
```

Puis sur les PC, sans aucun fichier à modifier :

```sh
loquet relay join               # sur ton PC, puis colle le code du serveur
loquet relay invite bob         # demande ton mot de passe, donne un code pour Bob

loquet relay join               # sur le PC de Bob, puis le code
```

Sans commande : `a` dans l'interface, puis « Rejoindre un relais », « Inviter quelqu'un » ou « Ajouter un téléphone ».

Toi et Bob êtes maintenant membres sur le PC l'un de l'autre, dans un groupe nommé `relais`, sans que rien ne soit ouvert : `loquet permission add relais in Minecraft`, puis `loquet open relais`. Le code sert une fois, pendant 24 heures. Donne-le à Bob par un moyen sûr : le premier qui s'en sert prend sa place. Le relais, lui, ne peut pas remplacer une clé. Si le PC de Bob ou le tien est éteint, tout se termine seul plus tard. `loquet relay list` dit où cela en est, et retirer Bob le retire aussi du relais.

**Un téléphone, avec ta box.** Si ton PC est relié à une box qui sait faire WireGuard, comme une Freebox, crée-y aussi une configuration pour le téléphone. `loquet phone bob telephone.conf`, ou « Ajouter un téléphone » dans l'interface, en fait un QR code qui ne mène qu'à ce PC : ni DNS, ni tout l'Internet du téléphone. Pas besoin de relais.

**Un téléphone, avec le relais,** n'a besoin que de l'application WireGuard : `loquet relay phone bob` montre un QR code à scanner avec elle, et ajoute le téléphone à Bob, avec les mêmes accès que ses autres appareils. Il joint ensuite ce PC par son adresse, par exemple celle que donne `loquet share`. Vers un fichier (`umask 077; loquet relay phone bob > bob.conf`, car il contient une clé), la même commande écrit la config, pour une tablette ou un PC sous Windows. Le relais doit être à jour. Sur GrapheneOS, désactive *VPN permanent* et *Bloquer les connexions sans VPN* pour l'application WireGuard, dans les paramètres VPN : ils sont activés d'office, et couperaient l'Internet du téléphone.

Une **application Android** est dans [`android`](android), encore en essai, avec un [APK signé](https://github.com/untypequicode/loquet/releases/tag/android-v0.1.3) : elle lit le même QR code, se connecte, et montre ce qui est ouvert avec le temps qui reste.

Les PC ne se voient que par paires : un même relais peut servir à plusieurs cercles d'amis. Sauvegarde son volume : avec une nouvelle clé, tous les liens sont à refaire.

Un relais marche aussi avec des liens déclarés dans NixOS. Permets les deux clés avec `loquet-relay allow <clé> <clé>` sur le serveur, mets `server.relay = true` sur le lien, et donne sa `publicKey` à chaque appareil.

### Une icône dans la barre du bureau

`services.loquet.tray.enable = true;` ajoute une icône StatusNotifierItem qui montre si quelque chose est ouvert. Son menu ouvre un groupe pour 2 h, ferme, coupe tout, choisit le tunnel complet et lance l'interface. Le logo ne parle que des accès : le tunnel est dans le menu et l'infobulle, et en petit signe dans les barres qui savent le montrer.

| <img src="icons/loquet-closed.svg" width="32" alt="Logo gris, fentes décalées"> | <img src="icons/loquet-open.svg" width="32" alt="Logo ambre, fentes alignées"> | <img src="icons/loquet-lockdown.svg" width="32" alt="Logo rouge, sans fente"> | <img src="icons/loquet-unreachable.svg" width="32" alt="Anneau gris vide"> |
|:---:|:---:|:---:|:---:|
| Rien d'ouvert | Un accès ouvert | Coupure d'urgence | Loquet ne répond pas |

### Tailscale (expérimental)

Cette partie est testée en machines virtuelles, mais pas encore avec de vrais comptes Tailscale.

Avec `services.tailscale.enable`, les appareils de ton compte sont reconnus tout seuls. Un appareil que quelqu'un partage avec toi s'associe à un membre avec `loquet device attach`, et suit alors les mêmes règles que par WireGuard.

## Comment ça marche

```mermaid
flowchart LR
  toi([Toi]) --> loquet["loquet<br>interface et commandes, sans root"]
  loquet -- socket --> loquetd["loquetd<br>root, démarré à la demande"]
  loquetd --> nft["nftables<br>vérifie chaque paquet"]
  loquetd --> liens["Liens WireGuard et routes"]
  membres([Membres]) <--> nft
```

Les règles sont dans le noyau, avec leur échéance : une fois posées, aucun programme de Loquet n'a besoin de tourner. `loquetd` s'arrête après 30 secondes sans demande. Les choix de conception sont notés dans [docs/adr](docs/adr).

## À savoir

- **NixOS seulement**, et encore jeune : lis les limites qui suivent avant de compter dessus.
- Le mot de passe protège de tes erreurs, pas d'un programme malveillant : un compte du groupe `docker` a déjà l'équivalent des droits root.
- Loquet ne protège que ce PC. Il ne sait pas ce qui est bloqué chez le membre.
- `tailscale ssh`, `serve`, `funnel` et Taildrop sont gérés par Tailscale avant le pare-feu : Loquet ne les voit pas.
- Un PC avec Loquet ne peut pas servir de routeur de sous-réseau ni de nœud de sortie Tailscale, ni utiliser ceux d'un autre.
- Docker sans root, Swarm et Podman ne sont pas testés.

## Développer

```sh
nix develop                 # cargo, clippy, rustfmt
nix develop .#android       # gradle et le SDK de Google, pour android/
nix build                   # le paquet
nix build .#checks.x86_64-linux.openings   # un test
```

Chaque fonction est testée par la commande `loquet`, dans des machines virtuelles, avec du vrai trafic : voir [nix/tests](nix/tests). Les termes du projet sont dans [GLOSSARY.md](GLOSSARY.md).

Les pull requests sont les bienvenues : voir [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[GPL-3.0](LICENSE)
