# Les commandes du site (`site/`), jouées pour de vrai, dans l'ordre de ses pages, et filmées.
# Une page qui change une commande change aussi ce fichier.
#
# Il écrit les démos (*.cast) et ce que chaque commande a répondu (sorties.json). `site/recolter.sh`
# les range dans le site.
{
  lib,
  loquetModule,
  relayImage,
  # "en" rejoue tout en anglais, avec des noms anglais, pour les pages de `/en/`.
  language ? "fr",
}:

let
  english = language == "en";
  locale = if english then "en_US" else "fr_FR";
  word = french: translation: if english then translation else french;

  # Les plus longs d'abord : le premier qui convient l'emporte.
  words = {
    french = [
      "telephone.conf"
      "fr_FR"
      "Accept-Language: fr"
      "bob-pc-bob"
      "pc-bob"
      "pc-emma"
      "pc-chloé"
      "chloé"
      "jeux"
      "soirée"
      "dépannage"
      "atelier"
      "travail"
      "maquette"
      "plage"
      "maison"
      "mon-pc"
      "emma tour"
      "emma portable"
      "Mon site"
      "Tu peux inviter"
      "est maintenant un membre"
      "Attention, accès sensible"
      "\"Oui\""
      "\"coupure d'urgence\""
      "grep actif"
      "Ouvert pour toi sur"
      "\"GROUPES\""
    ];
    translations = [
      "phone.conf"
      "en_US"
      "Accept-Language: en"
      "bob-desktop"
      "desktop"
      "emma-pc"
      "chloe-pc"
      "chloe"
      "games"
      "party"
      "helpdesk"
      "workshop"
      "work"
      "mockup"
      "beach"
      "home"
      "my-pc"
      "emma tower"
      "emma laptop"
      "My site"
      "You can invite"
      "is now a member"
      "Warning, sensitive access"
      "\"Yes\""
      "\"lockdown\""
      "grep active"
      "Open to you on"
      "\"GROUPS\""
    ];
  };
  translate = if english then lib.replaceStrings words.french words.translations else lib.id;

  relayNetwork = import ./relay-network.nix { inherit lib relayImage; };
  inherit (relayNetwork) relayAddress static;
  inherit (import ./network.nix { inherit lib loquetModule; }) wireguard;

  # Le tableau du schéma interactif de l'accueil.
  simulator = ../../site/src/data/simulateur.json;

  # Toutes les commandes de `loquet --help` doivent y être.
  reference =
    if english then
      ../../site/src/content/docs/en/commandes.mdx
    else
      ../../site/src/content/docs/commandes.mdx;

  # Un serveur WireGuard ordinaire, à côté du relais, pour l'import et le tunnel complet.
  tunnel = {
    server = "10.91.0.1";
    pc = "10.91.0.2";
  };

  computer =
    {
      hostName,
      user,
      vlan,
      address,
    }:
    { pkgs, ... }:
    {
      imports = [
        loquetModule
        (static "eth1" address)
      ];
      virtualisation.vlans = [ vlan ];
      networking = {
        hostName = lib.mkForce hostName;
        primaryIPAddress = lib.mkForce address;
        defaultGateway = "192.168.${toString vlan}.1";
      };
      i18n.defaultLocale = "${locale}.UTF-8";
      environment.systemPackages = [
        pkgs.curl
        pkgs.python3
        (pkgs.writeShellScriptBin "film" ''
          exec ${lib.getExe pkgs.python3} ${./film.py} "$@"
        '')
      ];
      services.loquet = {
        enable = true;
        users = [ user ];
      };
      # Le mot de passe est demandé pour de vrai.
      users.users.${user} = {
        isNormalUser = true;
        password = "secret";
        extraGroups = [ "wheel" ];
      };
    };
in
{
  name = "loquet-docs${lib.optionalString english "-en"}";

  nodes = {
    inherit (relayNetwork.nodes) boxa boxb;
    relay = {
      imports = [ relayNetwork.nodes.relay ];
      networking = {
        firewall = {
          allowedUDPPorts = [ 51820 ];
          interfaces.wg0.allowedTCPPorts = [ 80 ];
        };
        wireguard.interfaces.wg0 = {
          ips = [ "${tunnel.server}/24" ];
          listenPort = 51820;
          privateKey = wireguard.keys.server.private;
          peers = [
            {
              publicKey = wireguard.keys.pc.public;
              allowedIPs = [ "${tunnel.pc}/32" ];
            }
          ];
        };
      };
    };

    # Le lecteur, et son ami.
    pc = {
      imports = [
        (computer {
          hostName = word "mon-pc" "my-pc";
          user = "alice";
          vlan = 1;
          address = "192.168.1.20";
        })
      ];
      services.openssh.enable = true;
      services.loquet.memberPage.enable = true;
      environment.etc.${word "maison.conf" "home.conf"} = {
        mode = "0444";
        text = ''
          [Interface]
          PrivateKey = ${wireguard.keys.pc.private}
          Address = ${tunnel.pc}/32
          DNS = ${tunnel.server}

          [Peer]
          PublicKey = ${wireguard.keys.server.public}
          Endpoint = ${relayAddress}:51820
          AllowedIPs = 0.0.0.0/0
          PersistentKeepalive = 25
        '';
      };
      # Celui que la box donne au téléphone d'Emma.
      environment.etc.${word "telephone.conf" "phone.conf"} = {
        mode = "0444";
        text = ''
          [Interface]
          PrivateKey = ${wireguard.keys.alice.private}
          Address = 10.91.0.3/32
          DNS = ${tunnel.server}

          [Peer]
          PublicKey = ${wireguard.keys.server.public}
          Endpoint = ${relayAddress}:51820
          AllowedIPs = 0.0.0.0/0
        '';
      };
    };
    bob = computer {
      hostName = word "pc-bob" "desktop";
      user = "bob";
      vlan = 2;
      address = "192.168.2.40";
    };

    # Un téléphone : seulement WireGuard.
    phone = { pkgs, ... }: {
      imports = [ (static "eth1" "192.168.2.60") ];
      virtualisation.vlans = [ 2 ];
      networking = {
        primaryIPAddress = lib.mkForce "192.168.2.60";
        defaultGateway = "192.168.2.1";
        wireguard.enable = true;
      };
      environment.systemPackages = [
        pkgs.curl
        pkgs.wireguard-tools
      ];
    };

    # Ce que NixOS peut déclarer : un groupe permanent, et une machine à soi.
    declared = {
      imports = [
        (computer {
          hostName = word "mon-pc" "my-pc";
          user = "alice";
          vlan = 5;
          address = "192.168.5.20";
        })
      ];
      services.loquet = {
        links.${word "wg-amis" "wg-friends"} = {
          addresses = [ "10.90.0.2" ];
          privateKeyFile = "/etc/wg-amis.key";
          server = {
            publicKey = wireguard.keys.server.public;
            endpoint = "192.168.5.1:51820";
          };
        };
        links.${word "wg-portable" "wg-laptop"} = {
          addresses = [ "10.77.0.1" ];
          privateKeyFile = "/etc/wg-portable.key";
          listenPort = 51821;
          server.publicKey = wireguard.keys.alice.public;
        };
        ownDevices.${word "portable" "laptop"} = {
          link = word "wg-portable" "wg-laptop";
          addresses = [ "10.77.0.2" ];
        };
        groups.web = {
          link = word "wg-amis" "wg-friends";
          members.bob.devices.${word "pc-bob" "desktop"}.addresses = [ "10.90.0.4" ];
          incoming.tcp = [
            80
            443
          ];
        };
      };
      environment.etc = {
        "wg-amis.key" = {
          text = wireguard.keys.pc.private;
          mode = "0400";
        };
        "wg-portable.key" = {
          text = wireguard.keys.bob.private;
          mode = "0400";
        };
      };
    };

    # L'accueil : un PC déjà réglé, sans personne au bout du lien.
    demo = {
      imports = [
        (computer {
          hostName = word "mon-pc" "my-pc";
          user = "alice";
          vlan = 4;
          address = "192.168.4.20";
        })
      ];
      services.openssh.enable = true;
      services.loquet.links.${word "wg-amis" "wg-friends"} = {
        addresses = [ "10.90.0.2" ];
        # Une clé de test : un vrai secret n'irait pas dans le Nix store.
        privateKeyFile = "/etc/wg-amis.key";
        server = {
          publicKey = wireguard.keys.server.public;
          endpoint = "192.168.4.1:51820";
        };
      };
      environment.etc."wg-amis.key" = {
        text = wireguard.keys.pc.private;
        mode = "0400";
      };
    };
  };

  testScript = translate ''
    import itertools
    import json
    import shlex

    def loquet(args, user="root"):
        return f"su {user} -c 'cd /tmp; LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(machine, *commands, user="root"):
        output = ""
        for args in commands:
            output = machine.succeed(loquet(args, user))
        return output

    def log_in(machine, user):
        """Une vraie session, sans quoi polkit ne demande le mot de passe à personne."""
        machine.wait_until_tty_matches("1", "login: ")
        machine.send_chars(f"{user}\n")
        machine.wait_until_tty_matches("1", "Password: ")
        machine.send_chars("secret\n")
        machine.wait_until_succeeds(f"pgrep -u {user} -t tty1 bash")

    def film(machine, name, steps, cols=84, rows=18):
        """Joue la scène, garde l'enregistrement, et rend ce qui s'est affiché."""
        scene = json.dumps({"cols": cols, "rows": rows, "steps": steps, "env": {"LANG": "fr_FR.UTF-8"}})
        machine.succeed(f"rm -f /tmp/film.done; printf %s {shlex.quote(scene)} > /tmp/scene.json; chmod a+r /tmp/scene.json")
        machine.send_chars(f"clear; film /tmp/scene.json /tmp/{name}.cast 2> /tmp/film.log; echo $? > /tmp/film.done\n")
        machine.wait_until_succeeds("test -s /tmp/film.done", timeout=180)
        t.assertEqual(machine.succeed("cat /tmp/film.done").strip(), "0", machine.succeed("cat /tmp/film.log"))
        recorded = machine.succeed(f"cat /tmp/{name}.cast")
        (driver.out_dir / f"{name}.cast").write_text(clean(recorded))
        lines = recorded.splitlines()[1:]
        shown = "".join(json.loads(line)[2] for line in lines)
        print(f"SCÈNE {name}\n{shown}")
        return shown

    # Les adresses du relais sont tirées au hasard : la doc montre toujours les mêmes.
    examples = {}
    outputs = {}

    def clean(text):
        for real, example in examples.items():
            text = text.replace(real, example)
        return text

    def shows(machine, name, args, user="root", code=0):
        """La commande telle que la doc la donne, et ce qu'elle a répondu."""
        status, output = machine.execute(loquet(args, user))
        t.assertEqual(status, code, output)
        # Sans terminal, polkit s'en plaint : ce n'est pas Loquet.
        said = [line for line in output.splitlines() if not line.startswith("Error creating textual")]
        outputs[name] = {"commande": f"loquet {args}", "reponse": clean("\n".join(said)).strip()}
        print(f"SORTIE {name}\n{output}")
        return output

    def serve(machine, port, address="0.0.0.0"):
        machine.succeed(
            f"systemctl stop site-{port} || true",
            f"mkdir -p /tmp/site-{port}; echo 'Mon site' > /tmp/site-{port}/index.html",
            f"systemd-run --unit=site-{port} --collect python3 -m http.server {port} --bind {address} -d /tmp/site-{port}",
        )
        machine.wait_until_succeeds(f"ss -ltn | grep -q :{port}", timeout=20)

    def code_in(output):
        return next(word for word in output.split() if word.startswith("loquet1-"))

    def http(host, port):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    start_all()
    for machine in [boxa, boxb, relay, pc, bob, phone, declared, demo]:
        machine.wait_for_unit("multi-user.target")
    relay.wait_for_unit("docker.service")
    relay.succeed("docker load < /etc/loquet-relay.tar.gz", "cd /etc/relay && docker compose up -d --no-build --wait")
    for machine, user in [(pc, "alice"), (bob, "bob"), (demo, "alice")]:
        log_in(machine, user)

    password = [{"wait": "assword: "}, {"answer": "secret"}, {"prompt": True}]

    with subtest("Commencer : rejoindre le relais, puis inviter Bob"):
        first = code_in(relay.succeed(
            "cd /etc/relay && docker compose exec -T loquet-relay loquet-relay invite ${relayAddress} 2>/dev/null"
        ))
        shown = film(pc, "commencer-toi", [
            {"type": "loquet relay join", "wait": False},
            {"pause": 1.5},
            {"answer": first},
            {"prompt": True},
            {"pause": 1.5},
            {"type": "loquet relay invite bob", "wait": False},
            *password,
            {"pause": 3},
        ])
        t.assertIn("Tu peux inviter", shown)
        code = code_in(shown[shown.index("relay invite"):])
        shown = film(bob, "commencer-bob", [
            {"type": "loquet relay join", "wait": False},
            {"pause": 1.5},
            {"answer": code},
            *password,
            {"pause": 2},
        ])
        t.assertIn("est maintenant un membre", shown)
        pc.wait_until_succeeds("loquet relay list | grep 'bob: bob-pc-bob'", timeout=60)
        PC = run(pc, "link list").split("(")[1].split(",")[0]
        BOB = run(bob, "link list").split("(")[1].split(",")[0]
        examples.update({PC: "10.20.0.2", BOB: "10.20.0.3"})
        shows(pc, "relais-liste", "relay list", user="alice")
        shows(pc, "statut-debut", "status", user="alice")
        shows(pc, "lien-liste", "link list", user="alice")
        shows(bob, "statut-chez-bob", "status", user="bob")

    with subtest("Montrer mon site : le piège de 127.0.0.1, puis l'ouverture"):
        serve(pc, 5173, "127.0.0.1")
        shown = film(pc, "site-piege", [
            {"type": "loquet permission add relais --member bob in tcp 5173"},
            {"type": "loquet open relais --member bob in tcp 5173 --for 1h"},
            {"pause": 0.8},
            {"type": "loquet check bob 5173"},
            {"pause": 3},
        ])
        t.assertIn("127.0.0.1", shown)
        shows(pc, "site-local", "check bob 5173", user="alice", code=1)
        serve(pc, 5173)
        shown = film(pc, "site-ouvert", [
            {"type": "loquet check bob 5173"},
            {"pause": 1.5},
            {"type": "loquet link list"},
            {"pause": 1.5},
            {"type": "loquet status"},
            {"pause": 3},
        ])
        t.assertIn("Oui", shown)
        shows(pc, "site-oui", "check bob 5173", user="alice")

        # Loquet ferme aussi ce qui sort : Bob ouvre son propre groupe.
        bob.fail(http(PC, 5173))
        run(bob, "open relais", user="bob")
        bob.wait_until_succeeds(http(PC, 5173), timeout=60)
        # Rien d'autre, et rien dans l'autre sens que ce que Bob autorise.
        bob.fail(http(PC, 22))
        run(pc, "extend relais --member bob in tcp 5173 --for 30min", user="alice")
        run(pc, "close relais", user="alice")
        bob.fail(http(PC, 5173))
        shows(pc, "site-ferme", "check bob 5173", user="alice", code=1)
        run(pc, "permission remove relais --member bob in tcp 5173", user="alice")

    with subtest("Jouer ce soir : un groupe à part, un service connu"):
        serve(pc, 25565)
        run(pc, "group add jeux", user="alice")
        run(pc, "member add jeux bob")
        run(pc, "permission add jeux in Minecraft", user="alice")
        run(pc, "open jeux --for 3h", user="alice")
        shows(pc, "minecraft-check", "check bob 25565", user="alice")
        shows(pc, "minecraft-statut", "status", user="alice")
        bob.wait_until_succeeds(http(PC, 25565), timeout=60)
        bob.fail(http(PC, 5173))
        run(pc, "extend jeux --for 1h", user="alice")
        shows(pc, "minecraft-prolonge", "status", user="alice")
        run(pc, "close jeux", user="alice")
        bob.fail(http(PC, 25565))

    with subtest("SSH : sensible, donc un mot de passe à chaque ouverture"):
        reaches_ssh = f"ssh-keyscan -T 3 {PC} 2>/dev/null | grep -q ssh-"
        bob.fail(reaches_ssh)
        shown = film(pc, "ssh", [
            {"type": "loquet permission add relais --member bob in SSH"},
            {"pause": 2},
            {"type": "loquet open relais --member bob in SSH --for 1h", "wait": False},
            *password,
            {"pause": 1},
            {"type": "loquet check bob 22"},
            {"pause": 3},
        ])
        t.assertIn("Attention, accès sensible", shown)
        t.assertIn("Oui", shown)
        bob.wait_until_succeeds(reaches_ssh, timeout=30)
        shows(pc, "ssh-trop-long", "open relais --member bob in SSH --for 9h", code=1)
        shows(pc, "ssh-sans-mot-de-passe", "extend relais --member bob in SSH", user="alice", code=1)
        run(pc, "close relais --member bob in SSH", user="alice")
        bob.fail(reaches_ssh)
        run(pc, "permission remove relais --member bob in SSH", user="alice")

    with subtest("Partager un fichier, sans rien ouvrir d'autre"):
        pc.succeed(
            "su alice -c 'mkdir -p ~/photos; echo page > ~/maquette.html; echo image > ~/photos/plage.jpg; echo x > ~/photos/.cache'"
        )
        shows(pc, "partage", "share /home/alice/maquette.html --with bob", user="alice")
        bob.wait_until_succeeds(http(PC, 8000) + "maquette.html", timeout=60)
        shows(pc, "partage-dossier", "share /home/alice/photos --with bob --for 1j", user="alice")
        bob.wait_until_succeeds(http(PC, 8001) + " | grep plage.jpg", timeout=60)
        bob.fail(http(PC, 8001) + ".cache")
        shows(pc, "partage-liste", "share list", user="alice")
        shows(pc, "partage-plusieurs", "share extend", user="alice", code=1)
        run(pc, "share extend photos --for 1h", user="alice")
        run(pc, "share stop maquette.html", user="alice")
        bob.fail(http(PC, 8000) + "maquette.html")
        shows(pc, "partage-perso", "share /home/alice --with bob", user="alice", code=1)
        run(pc, "share stop", user="alice")
        shows(pc, "partage-fini", "share list", user="alice")
        film(pc, "partage", [
            {"type": "loquet share ~/maquette.html --with bob"},
            {"pause": 3},
            {"type": "loquet share list"},
            {"pause": 2},
            {"type": "loquet share stop"},
            {"pause": 1.5},
        ])

    with subtest("Ouvrir à une seule personne, ou une seule chose"):
        run(pc, "permission add jeux in tcp 8080", user="alice")
        run(pc, "open jeux --member bob --for 30min", user="alice")
        shows(pc, "seul-membre", "status", user="alice")
        run(pc, "close jeux", user="alice")
        run(pc, "open jeux in tcp 8080 --for 30min", user="alice")
        shows(pc, "seul-port", "status", user="alice")
        shows(pc, "seul-port-check", "check bob 25565", user="alice", code=1)
        run(pc, "close jeux in tcp 8080", user="alice")
        run(pc, "open jeux --until-reboot", user="alice")
        shows(pc, "jusquau-redemarrage", "status", user="alice")
        shows(pc, "partie-plus-large", "close jeux in tcp 8080", user="alice", code=1)
        run(pc, "close jeux", user="alice")
        run(pc, "permission remove jeux in tcp 8080", user="alice")

    with subtest("Joindre un service chez Bob, et limiter ce qui sort"):
        for port in [8080, 9090]:
            serve(bob, port)
        pc.fail(http(BOB, 8080))
        run(pc, "open relais", user="alice")
        # Bob n'a encore rien autorisé.
        pc.fail(http(BOB, 8080))
        run(bob, "permission add relais in tcp 8080", "permission add relais in tcp 9090", user="bob")
        pc.wait_until_succeeds(http(BOB, 8080), timeout=60)
        pc.succeed(http("bob", 8080), http(BOB, 9090))
        run(pc, "permission add relais out tcp 8080", user="alice")
        pc.succeed(http(BOB, 8080))
        pc.fail(http(BOB, 9090))
        shows(pc, "sortant-limite", "status", user="alice")
        run(pc, "permission add relais out all", user="alice")
        pc.succeed(http(BOB, 9090))
        run(pc, "close relais", user="alice")
        pc.fail(http(BOB, 8080))

    with subtest("Un téléphone, avec l'application WireGuard seulement"):
        run(pc, "permission add relais in tcp 5173", "open relais --for 1h", user="alice")
        pc.succeed("LANG=fr_FR.UTF-8 loquet relay phone chloé > /root/chloe.conf 2> /root/notes")
        outputs["telephone"] = {
            "commande": "loquet relay phone chloé",
            "reponse": clean(pc.succeed("cat /root/notes")).strip(),
        }
        config = pc.succeed("cat /root/chloe.conf; rm /root/chloe.conf")
        phone.succeed(f"install -d -m700 /etc/wireguard; cat > /etc/wireguard/loquet.conf << 'FIN'\n{config}\nFIN")
        examples[config.split("Address = ")[1].split("/")[0]] = "10.20.0.4"
        phone.succeed("wg-quick up loquet")
        phone.wait_until_succeeds(http(PC, 5173), timeout=60)
        phone.fail(http(PC, 25565))
        page = phone.succeed(f"curl -sf -m 3 -H 'Accept-Language: fr' http://{PC}:7070/")
        t.assertIn("Ouvert pour toi sur mon-pc", page)
        outputs["page-membre"] = {"commande": "", "reponse": clean(page)}
        shows(pc, "telephone-statut", "status", user="alice")
        # Dans deux groupes, avec le même QR code : les accès s'additionnent.
        run(pc, "member add jeux chloé")
        run(pc, "open jeux --for 1h", user="alice")
        phone.wait_until_succeeds(http(PC, 25565), timeout=60)
        phone.succeed(http(PC, 5173))
        run(pc, "close relais", user="alice")
        phone.succeed(http(PC, 25565))
        phone.fail(http(PC, 5173))
        run(pc, "close jeux", "member remove jeux chloé", user="alice")
        phone.fail(f"curl -sf -m 3 http://{PC}:7070/")
        run(pc, "permission remove relais in tcp 5173", user="alice")

    with subtest("Inviter : voir où en est une invitation, et l'annuler"):
        run(pc, "relay invite david --for 1h")
        shows(pc, "invitation-attente", "relay list", user="alice")
        run(pc, "relay cancel david", user="alice")

    with subtest("L'interface : inviter par le relais, puis annuler"):
        shown = film(pc, "interface-inviter", [
            {"type": "loquet", "wait": False},
            {"wait": "GROUPES"},
            {"pause": 1.5},
            # Jusqu'à la page des relais, la dernière.
            *[{"key": "\u001b[B"}, {"pause": 0.3}] * 6,
            {"pause": 1.5},
            {"key": "a"},
            {"pause": 2},
            {"key": "\r"},
            {"pause": 1.5},
            {"answer": "david"},
            {"wait": "assword: "},
            {"answer": "secret"},
            {"wait": "loquet1-"},
            {"pause": 4},
            {"key": "\r"},
            {"pause": 2},
            {"key": "\u001b[C"},
            {"pause": 0.5},
            {"key": "\u001b[B"},
            {"pause": 1},
            {"key": "s"},
            {"pause": 2},
            {"key": "\r"},
            {"pause": 2.5},
        ], cols=96, rows=24)
        t.assertIn("lq-relais", shown)
        t.assertNotIn("david", run(pc, "relay list", user="alice"))

    with subtest("Tout couper, puis lever la coupure"):
        run(pc, "open jeux", user="alice")
        bob.wait_until_succeeds(http(PC, 25565), timeout=60)
        shown = film(pc, "coupure", [
            {"type": "loquet lockdown"},
            {"pause": 2.5},
            {"type": "loquet check bob 25565"},
            {"pause": 2.5},
            {"type": "loquet lockdown --lift", "wait": False},
            *password,
            {"pause": 1},
            {"type": "loquet status"},
            {"pause": 3},
        ], rows=30)
        t.assertIn("coupure d'urgence", shown)
        bob.fail(http(PC, 25565))
        shows(pc, "coupure", "lockdown", user="alice")
        shows(pc, "coupure-statut", "status", user="alice")
        shows(pc, "coupure-check", "check bob 25565", user="alice", code=1)
        shows(pc, "coupure-ouvrir", "open jeux", user="alice", code=1)
        run(pc, "lockdown --lift")
        bob.fail(http(PC, 25565))

    with subtest("Tout Internet par un lien importé"):
        shows(pc, "import", "import /etc/maison.conf", user="alice")
        shows(pc, "vpn-liste", "vpn", user="alice")
        shown = film(pc, "vpn", [
            {"type": "loquet vpn on maison", "wait": False},
            *password,
            {"pause": 3},
            {"type": "loquet vpn off"},
            {"pause": 2},
        ])
        shows(pc, "vpn-on", "vpn on maison", user="alice")
        pc.wait_until_succeeds("LANG=fr_FR.UTF-8 loquet vpn | grep actif", timeout=60)
        shows(pc, "vpn-actif", "vpn", user="alice")
        shows(pc, "vpn-relais", "vpn on relais", code=1)
        # Il ne laisse entrer personne.
        relay.fail(http("${tunnel.pc}", 5173))
        shows(pc, "vpn-off", "vpn off", user="alice")
        shows(pc, "liens", "link list", user="alice")
        config = pc.succeed("LANG=fr_FR.UTF-8 loquet phone emma /etc/telephone.conf 2> /root/notes")
        t.assertIn("AllowedIPs = ${tunnel.pc}/32", config)
        t.assertNotIn("DNS", config)
        outputs["telephone-box"] = {
            "commande": "loquet phone emma telephone.conf",
            "reponse": pc.succeed("cat /root/notes").strip(),
        }
        run(pc, "group remove maison", user="alice")
        shows(pc, "deux-liens", "group add travail", user="alice")
        run(pc, "member add travail emma")
        run(pc, "device add emma pc-emma 10.91.0.9", "permission add travail in tcp 3000", user="alice")
        shows(pc, "sans-lien", "open travail", user="alice", code=1)
        run(pc, "group link travail lq-maison", "open travail", user="alice")
        shows(pc, "retirer-import", "member remove travail emma", user="alice")
        run(pc, "group remove travail", user="alice")
        run(pc, "link remove lq-maison", user="alice")

    with subtest("Retirer quelqu'un"):
        shows(pc, "retirer-un-groupe", "member remove jeux bob", user="alice")
        shows(pc, "retirer-telephone", "device remove chloé chloé-telephone", user="alice")
        shows(pc, "retirer-partout", "member remove relais bob", user="alice")
        shows(pc, "retirer-statut", "status", user="alice")
        bob.wait_until_fails(f"ping -c1 -W2 {PC}", timeout=30)

    with subtest("Le catalogue, les services et les noms"):
        shows(demo, "services", "service list", user="alice")
        shows(demo, "service-ajoute", "service add Factorio udp 34197", user="alice")
        run(demo, "service add Blog tcp 4000-4010 --except 4005", user="alice")
        shows(demo, "service-marque", "service mark Blog", user="alice")
        shows(demo, "services-apres", "service list", user="alice")
        shows(demo, "service-demarque", "service unmark Blog", user="alice", code=1)
        run(demo, "service unmark Blog")
        run(demo, "service add Blog tcp 4020", "service remove Blog tcp 4020", "service remove Blog", "service remove Factorio", user="alice")

    with subtest("Groupes, membres et appareils à la main"):
        run(demo, "group add essai", "group rename essai atelier", user="alice")
        run(demo, "member add atelier emma")
        run(demo, "device add emma tour 10.90.0.8", "device add emma tour fd90::8", "device add emma portable 10.90.0.9", user="alice")
        shows(demo, "deux-appareils", "status", user="alice")
        run(demo, "member primary emma portable", "device rename emma tour bureau", user="alice")
        run(demo, "device remove emma bureau fd90::8", "device remove emma bureau", user="alice")
        run(demo, 'permission add atelier in tcp 3000-3999 --except MySQL --except "Bureau à distance" --except "T3 Code"', user="alice")
        shows(demo, "etendue", "status", user="alice")
        run(demo, "group remove atelier", user="alice")

    with subtest("Un conteneur Docker : ce PC envoie le port ailleurs"):
        run(demo, "group add docker", user="alice")
        run(demo, "member add docker bob")
        run(demo, "device add bob pc-bob 10.90.0.4", "permission add docker in tcp 8080", "open docker", user="alice")
        demo.succeed(
            "nft add table ip essai",
            "nft 'add chain ip essai entree { type nat hook prerouting priority -110; }'",
            "nft add rule ip essai entree tcp dport 8080 dnat to 172.17.0.2:80",
        )
        shows(demo, "docker-check", "check bob 8080", user="alice", code=2)
        demo.succeed("nft delete table ip essai")
        shows(demo, "rien-n-ecoute", "check bob 8080", user="alice", code=1)
        shows(demo, "pas-autorise", "check bob 9000", user="alice", code=1)
        run(demo, "open docker --for 1s", user="alice")
        demo.sleep(3)
        shows(demo, "expire", "check bob 8080", user="alice", code=1)
        run(demo, "group remove docker", user="alice")

    with subtest("Ce que NixOS déclare"):
        shows(declared, "nixos-statut", "status", user="alice")
        shows(declared, "nixos-modifier", "member add web chloé", user="alice", code=1)
        shows(declared, "nixos-deja-ouvert", "open web --for 1h", user="alice", code=1)
        run(declared, "close web", user="alice")
        shows(declared, "nixos-ferme", "status", user="alice")
        run(declared, "open web", user="alice")

    with subtest("Toutes les commandes de l'aide sont dans la doc"):
        usage = shows(pc, "aide", "--help", user="alice")
        shows(pc, "version", "--version", user="alice")
        with open("${reference}") as file:
            documented = file.read()
        missing = []
        for line in usage.splitlines():
            if line.startswith("  loquet "):
                words = list(itertools.takewhile(str.isalpha, line.strip().split("  ")[0].split()))
                if f"`{' '.join(words)}" not in documented:
                    missing.append(" ".join(words))
        t.assertEqual(missing, [])


    with subtest("Accueil : le schéma interactif dit la même chose que Loquet"):
        with open("${simulator}") as file:
            simulator = json.load(file)
        # Le tableau garde les noms français.
        members = {"bob": "bob", "chlo\u00e9": "chloé"}
        run(
            demo,
            "group add soirée",
            "member add soirée bob",
            "member add soirée chloé",
            "device add bob pc-bob 10.90.0.4",
            "device add chloé pc-chloé 10.90.0.5",
            "permission add soirée in Minecraft",
            "permission add soirée --member bob in tcp 5173",
        )
        for port in [5173, 25565]:
            demo.succeed(f"systemd-run python3 -m http.server {port} -d /var/empty")
            demo.wait_until_succeeds(f"ss -ltn | grep -q :{port}", timeout=20)
        states = {
            "ferme": [],
            "ouvert": ["open soirée --for 2h"],
            "coupe": ["lockdown"],
        }
        for state, commands in states.items():
            run(demo, *commands)
            for case in simulator["cas"]:
                if case["etat"] != state:
                    continue
                status, output = demo.execute(loquet(f"check {members[case['qui']]} {case['port']} --json"))
                print(state, case, output)
                found = json.loads(output)
                t.assertEqual((found["answer"], found.get("reason")), (case["reponse"], case.get("raison")), case)
        run(demo, "lockdown --lift")

    with subtest("Garder un groupe : le code NixOS"):
        shows(demo, "export", "export-nix soirée", user="alice")
        shows(pc, "export-relais", "export-nix jeux", user="alice", code=1)

    with subtest("Accueil : ouvrir, fermer et tout couper dans l'interface"):
        run(demo, "group add dépannage", "member add dépannage bob", "permission add dépannage in SSH")
        film(demo, "accueil", [
            {"type": "loquet", "wait": False},
            {"wait": "GROUPES"},
            {"pause": 2},
            {"key": "\u001b[B"},
            {"pause": 1.5},
            {"key": "o"},
            {"pause": 2.5},
            {"key": "\r"},
            {"pause": 3},
            {"key": "f"},
            {"pause": 2.5},
            {"key": "!"},
            {"pause": 2.5},
            {"key": "\r"},
            {"pause": 3.5},
        ], cols=96, rows=24)
        t.assertTrue(json.loads(run(demo, "status --json"))["lockdown"])

    (driver.out_dir / "sorties.json").write_text(json.dumps(outputs, ensure_ascii=False, indent=2) + "\n")
  '';
}
