# Loquet

**Décide qui peut joindre quoi sur ta machine NixOS, par WireGuard et Tailscale.**

[English](README.md)

Tu veux montrer à un ami le site que tu développes, héberger une partie pour la soirée ou prêter un accès SSH pendant une heure, sans laisser un port ouvert pendant des mois. Avec Loquet, un groupe de personnes reçoit exactement les ports que tu as choisis, pour la durée que tu as choisie, et l'accès se referme tout seul.

![Ouvrir un groupe pour deux heures, le fermer, puis tout couper](docs/images/demo.fr.gif)

## Ce qu'il fait

- **Fermé par défaut.** Rien ne passe par tes liens privés, sauf ce qu'un groupe autorise, dans les deux sens.
- **Des ouvertures qui ont une fin.** Ouvre un groupe, un seul membre ou un seul port pour 30 minutes, 2 heures ou la durée que tu veux. À la fin, même les connexions en cours sont coupées, y compris si Loquet est arrêté. Le temps de veille compte.
- **Une coupure d'urgence.** `!` dans l'interface, ou `loquet lockdown`, coupe tous les groupes d'un coup. Elle survit à un redémarrage, jusqu'à ce que tu la lèves avec ton mot de passe.
- **Les accès sensibles sont signalés.** SSH, bases de données, bureau à distance et autres demandent ton mot de passe à chaque fois, pour 8 heures au maximum, quels que soient le nom ou la plage de ports.
- **Une réponse quand ça ne marche pas.** `loquet check bob 3000` dit si Bob peut joindre ce port et, sinon, pourquoi.
- **Des noms plutôt que des adresses.** `http://bob-desktop:3000` fonctionne, sur ce PC seulement.
- **Tout ton trafic par un serveur, quand tu veux.** `loquet vpn on` fait passer tout Internet par un lien WireGuard, DNS compris. Si le tunnel tombe, rien ne passe à côté.
- **Tes propres machines restent reliées.** Les appareils de ton compte Tailscale se joignent librement, même pendant une coupure d'urgence.

Il filtre aussi les ports publiés par Docker, te prévient par une notification 5 minutes avant la fin d'une ouverture, importe une config WireGuard existante et exporte un groupe en code Nix.

| Ouvrir un accès sensible | La coupure d'urgence |
|---|---|
| ![La fenêtre d'ouverture prévient que SSH est sensible](docs/images/open.fr.png) | ![Tous les groupes sont affichés comme coupés](docs/images/lockdown.fr.png) |

## Installer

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

## Utiliser

Lance `loquet` pour ouvrir l'interface. Tout se fait aussi en ligne de commande :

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

`loquet status` montre tout et `loquet --help` liste les commandes. Pour les scripts, `status`, `check` et `vpn` acceptent `--json`.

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

Les membres et tes propres machines gardent leurs connexions. Le tunnel ne laisse entrer personne, dure jusqu'à `vpn off` ou au redémarrage, et bloque Internet s'il tombe. L'IPv6 est bloquée aussi si le lien n'en a pas. La coupure d'urgence n'y touche pas.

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

### Une icône dans la barre du bureau

`services.loquet.tray.enable = true;` ajoute une icône StatusNotifierItem qui montre si quelque chose est ouvert. Son menu ouvre un groupe pour 2 h, ferme, coupe tout, choisit le tunnel complet et lance l'interface. Le cadenas ne parle que des accès : le tunnel est dans le menu et l'infobulle, et en petit signe dans les barres qui savent le montrer.

| <img src="icons/loquet-closed.svg" width="32" alt="Cadenas fermé"> | <img src="icons/loquet-open.svg" width="32" alt="Cadenas jaune ouvert"> | <img src="icons/loquet-lockdown.svg" width="32" alt="Sens interdit rouge"> | <img src="icons/loquet-unreachable.svg" width="32" alt="Triangle d'avertissement"> |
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
nix build                   # le paquet
nix build .#checks.x86_64-linux.openings   # un test
```

Chaque fonction est testée par la commande `loquet`, dans des machines virtuelles, avec du vrai trafic : voir [nix/tests](nix/tests). Les termes du projet sont dans [GLOSSARY.md](GLOSSARY.md).

## Licence

[GPL-3.0](LICENSE)
