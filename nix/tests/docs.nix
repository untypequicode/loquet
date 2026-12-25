# Les commandes du site (`site/`), jouées pour de vrai, dans l'ordre de ses pages, et filmées.
# Une page qui change une commande change aussi ce fichier.
#
#   nix build .#checks.x86_64-linux.docs, puis copier de result/ vers site/public/demos/
{
  lib,
  loquetModule,
  relayImage,
}:

let
  relayNetwork = import ./relay-network.nix { inherit lib relayImage; };
  inherit (relayNetwork) relayAddress static;
  inherit (import ./network.nix { inherit lib loquetModule; }) wireguard;

  # Le tableau du schéma interactif de l'accueil.
  simulator = ../../site/src/data/simulateur.json;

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
      i18n.defaultLocale = "fr_FR.UTF-8";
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
  name = "loquet-docs";

  nodes = {
    inherit (relayNetwork.nodes) boxa boxb relay;

    # Le lecteur, et son ami.
    pc = computer {
      hostName = "mon-pc";
      user = "alice";
      vlan = 1;
      address = "192.168.1.20";
    };
    bob = computer {
      hostName = "pc-bob";
      user = "bob";
      vlan = 2;
      address = "192.168.2.40";
    };

    # L'accueil : un PC déjà réglé, sans personne au bout du lien.
    demo = {
      imports = [
        (computer {
          hostName = "mon-pc";
          user = "alice";
          vlan = 4;
          address = "192.168.4.20";
        })
      ];
      services.openssh.enable = true;
      services.loquet.links.wg-amis = {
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

  testScript = ''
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
        scene = json.dumps({"cols": cols, "rows": rows, "steps": steps})
        machine.succeed(f"rm -f /tmp/film.done; printf %s {shlex.quote(scene)} > /tmp/scene.json; chmod a+r /tmp/scene.json")
        machine.send_chars(f"clear; film /tmp/scene.json /tmp/{name}.cast 2> /tmp/film.log; echo $? > /tmp/film.done\n")
        machine.wait_until_succeeds("test -s /tmp/film.done", timeout=180)
        t.assertEqual(machine.succeed("cat /tmp/film.done").strip(), "0", machine.succeed("cat /tmp/film.log"))
        machine.copy_from_machine(f"/tmp/{name}.cast")
        lines = machine.succeed(f"cat /tmp/{name}.cast").splitlines()[1:]
        shown = "".join(json.loads(line)[2] for line in lines)
        print(f"SCÈNE {name}\n{shown}")
        return shown

    def code_in(output):
        return next(word for word in output.split() if word.startswith("loquet1-"))

    def http(host, port):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    start_all()
    for machine in [boxa, boxb, relay, pc, bob, demo]:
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
        print(run(pc, "relay list", user="alice"), run(pc, "status", user="alice"), run(pc, "link list", user="alice"))
        print(run(bob, "status", user="bob"))
        PC = run(pc, "link list").split("(")[1].split(",")[0]

    with subtest("Montrer mon site : le piège de 127.0.0.1, puis l'ouverture"):
        pc.succeed("mkdir -p /tmp/site; echo '<h1>Mon site</h1>' > /tmp/site/index.html")
        def serve(address):
            pc.succeed(
                "systemctl stop site || true",
                f"systemd-run --unit=site --collect python3 -m http.server 5173 --bind {address} -d /tmp/site",
            )
            pc.wait_until_succeeds("ss -ltn | grep -q :5173", timeout=20)

        serve("127.0.0.1")
        shown = film(pc, "site-piege", [
            {"type": "loquet permission add relais --member bob in tcp 5173"},
            {"type": "loquet open relais --member bob in tcp 5173 --for 1h"},
            {"pause": 0.8},
            {"type": "loquet check bob 5173"},
            {"pause": 3},
        ])
        t.assertIn("127.0.0.1", shown)
        serve("0.0.0.0")
        shown = film(pc, "site-ouvert", [
            {"type": "loquet check bob 5173"},
            {"pause": 1.5},
            {"type": "loquet link list"},
            {"pause": 1.5},
            {"type": "loquet status"},
            {"pause": 3},
        ])
        t.assertIn("Oui", shown)

        # Loquet ferme aussi ce qui sort : Bob ouvre son propre groupe.
        bob.fail(http(PC, 5173))
        run(bob, "open relais", user="bob")
        bob.wait_until_succeeds(http(PC, 5173), timeout=60)
        # Rien d'autre, et rien dans l'autre sens que ce que Bob autorise.
        bob.fail(http(PC, 22))
        run(pc, "extend relais --member bob in tcp 5173 --for 30min", user="alice")
        run(pc, "close relais", user="alice")
        bob.fail(http(PC, 5173))
        print(pc.execute(loquet("check bob 5173", "alice"))[1])

    with subtest("Accueil : le schéma interactif dit la même chose que Loquet"):
        with open("${simulator}") as file:
            simulator = json.load(file)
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
                status, output = demo.execute(loquet(f"check {case['qui']} {case['port']} --json"))
                print(state, case, output)
                found = json.loads(output)
                t.assertEqual((found["answer"], found.get("reason")), (case["reponse"], case.get("raison")), case)
        run(demo, "lockdown --lift")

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
  '';
}
