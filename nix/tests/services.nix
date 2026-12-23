# Les services nommés et les accès sensibles, vérifiés avec du vrai trafic : alice
# est dans un groupe permanent, bob dans des groupes limités.
#
# polkit accepte root sans mot de passe. owner, sans terminal, ne peut pas le
# donner : ce qui lui est refusé et que root peut faire demande donc le mot de passe.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses keys;

  echo = import ./echo.nix;

  # Des ports de plus que ceux de `echo.nix`, qui répondent comme son port 80.
  extraPorts = [
    22
    3773
    9000
    25565
  ];
in
{
  name = "loquet-services";

  nodes = network.nodes // {
    bob =
      { pkgs, ... }:
      {
        imports = [ network.nodes.bob ];
        environment.systemPackages = [ pkgs.socat ];
      };

    pc =
      { pkgs, ... }:
      {
        imports = [
          network.nodes.pc
          echo
        ];
        systemd.services = lib.listToAttrs (
          map (port: {
            name = "echo-${toString port}";
            value = {
              wantedBy = [ "multi-user.target" ];
              serviceConfig.ExecStart = "${lib.getExe pkgs.socat} TCP6-LISTEN:${toString port},ipv6only=0,fork,reuseaddr TCP:127.0.0.1:80";
            };
          }) extraPorts
        );
        services.loquet = {
          links.wg-friends = {
            addresses = [ addresses.pc ];
            # Une clé de test : un vrai secret n'irait pas dans le Nix store.
            privateKeyFile = "/etc/wg-friends.key";
            server = {
              publicKey = keys.server.public;
              inherit (wireguard) endpoint;
            };
          };
          services = {
            "Site interne".tcp = [
              {
                from = 8000;
                to = 9000;
                except = [ "Admin" ];
              }
            ];
            Admin = {
              tcp = [ 9000 ];
              sensitive = true;
            };
          };
          groups.friends = {
            link = "wg-friends";
            members.alice.devices.laptop.addresses = [ addresses.alice ];
            incoming = {
              tcp = [
                {
                  from = 3000;
                  to = 3999;
                  except = [
                    "T3 Code"
                    3600
                  ];
                }
              ];
              services = [
                "SSH"
                "Site interne"
              ];
            };
          };
        };
        # Le seul compte qui connaît un mot de passe d'administrateur.
        users.users.owner = {
          password = "secret";
          extraGroups = [ "wheel" ];
        };
        environment.etc."wg-friends.key" = {
          text = keys.pc.private;
          mode = "0400";
        };
      };
  };

  testScript = ''
    import json

    PC, ALICE, BOB = "${addresses.pc}", "${addresses.alice}", "${addresses.bob}"

    def loquet(args, user="owner"):
        return f"su {user} -c 'LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="owner"):
        for args in commands:
            output = pc.succeed(loquet(args, user))
        return output

    def refused(args, explanation, code=1, user="owner"):
        status, output = pc.execute(loquet(args, user))
        t.assertEqual(status, code, output)
        t.assertIn(explanation, output)
        return output

    def needs_password(args):
        return refused(args, "Mot de passe non donné ou refusé")

    def group(name):
        groups = json.loads(run("status --json"))["groups"]
        return next(group for group in groups if group["name"] == name)

    def http(port):
        return f"curl -sf --noproxy '*' -m 3 http://{PC}:{port}/"

    def reaches(machine, *ports):
        for port in ports:
            machine.succeed(http(port))

    def is_blocked(machine, *ports):
        for port in ports:
            machine.fail(http(port))

    def udp(port):
        return f"echo hello | socat -t2 - UDP:{PC}:{port} | grep hello"

    PASSWORD = r"(Password|Mot de passe) ?:"

    # Sans la suite : la console n'affiche pas les accents.
    SENSITIVE_PROMPT = "ouvrir un acc"

    def on_tty(command, prompt):
        """Tape la commande dans la session de owner, et attend la question."""
        pc.succeed("rm -f /tmp/output /tmp/code")
        pc.send_chars("clear\n")
        pc.wait_until_succeeds("! grep -qa assword /dev/vcs1")
        pc.send_chars(f"LANG=fr_FR.UTF-8 loquet {command} 2>/tmp/output; echo $? >/tmp/code\n")
        pc.wait_until_tty_matches("1", prompt + r"[\s\S]*" + PASSWORD)

    def answer(password):
        pc.send_chars(f"{password}\n")
        pc.wait_until_succeeds("test -s /tmp/code", timeout=60)
        return int(pc.succeed("cat /tmp/code")), pc.succeed("cat /tmp/output")

    start_all()
    for machine in [server, alice, bob, pc]:
        machine.wait_for_unit("multi-user.target")
    alice.wait_until_succeeds(http(3500), timeout=60)

    with subtest("le catalogue est prérempli et signale les accès sensibles"):
        catalog = run("service list").splitlines()
        for name in ["SSH", "T3 Code", "PostgreSQL", "MySQL", "Redis", "MongoDB", "SMB", "NFS",
                     "Bureau à distance", "API Docker", "Admin"]:
            [line] = [line for line in catalog if line.startswith(f"{name} (")]
            t.assertTrue(line.endswith(", sensible"), line)
        t.assertIn("Minecraft (TCP 25565, UDP 19132)", catalog)
        t.assertIn("Site interne (TCP 8000-8999)", catalog)

    with subtest("NixOS accepte les services et les exclusions, sans limite de durée"):
        reaches(alice, 22, 3500, 8080)
        is_blocked(alice, 3600, 3773, 9000, 25565)
        output = run("status")
        t.assertIn("friends (permanent)\n", output)
        t.assertIn("    TCP 3000-3599, 3601-3772, 3774-3999\n    SSH (TCP 22)\n", output)
        t.assertIn("  Accès sensibles\n    Bureau à distance, MySQL, SSH", output)
        refused("service add Admin tcp 9001", "déclaré dans la config NixOS")
        refused("service unmark Admin", "déclaré dans la config NixOS")

    with subtest("rouvrir un groupe permanent sensible demande le mot de passe, pas le fermer"):
        run("close friends")
        is_blocked(alice, 22, 8080)
        output = needs_password("open friends")
        t.assertIn("accès sensible : Bureau à distance, MySQL, SSH", output)
        is_blocked(alice, 22, 8080)
        # Le reste s'ouvre seul, sans mot de passe.
        run("open friends in \"Site interne\"")
        reaches(alice, 8080)
        is_blocked(alice, 22)
        run("open friends", user="root")
        reaches(alice, 22, 8080)
        t.assertEqual(group("friends")["openings"], [])

    run("group add jeux", "member add jeux bob", f"device add bob portable {BOB}", user="root")

    with subtest("un service nommé, à soi ou du catalogue"):
        run("service add \"Mon jeu\" tcp 3500 udp 5000-5001", "permission add jeux in \"Mon jeu\"")
        run("permission add jeux in Minecraft")
        t.assertIn("    Mon jeu (TCP 3500, UDP 5000-5001)\n", run("status"))
        run("open jeux in \"Mon jeu\" --until-reboot")
        t.assertIn("tous les membres, Entrant Mon jeu, jusqu'au redémarrage", run("status"))
        bob.wait_until_succeeds(http(3500), timeout=30)
        bob.succeed(udp(5000))
        is_blocked(bob, 25565)
        # Un port se ferme aussi quand il est ouvert par le nom d'un service.
        refused("close jeux in tcp 3500", "ouverture plus large")
        run("close jeux in tcp 8080", "close jeux in \"Mon jeu\"")
        is_blocked(bob, 3500)
        run("open jeux --until-reboot")
        reaches(bob, 3500, 25565)
        # Changer le service change tout de suite les groupes actifs.
        run("service add \"Mon jeu\" tcp 8080", "service remove \"Mon jeu\" tcp 3500")
        reaches(bob, 8080)
        is_blocked(bob, 3500)
        refused("service remove \"Mon jeu\"", "encore autorisé dans : jeux")

    with subtest("rien ne rend sensible une ouverture de plus de 8 h, même root"):
        for args in [
            "permission add jeux in SSH",
            "permission add jeux --member bob in tcp 20-30",
            "service add \"Mon jeu\" tcp 22",
        ]:
            refused(args, "8 h au maximum", user="root")
        is_blocked(bob, 22)
        run("close jeux")

    with subtest("ajouter un accès sensible à un groupe actif demande le mot de passe"):
        run("open jeux")
        for args in [
            "permission add jeux in SSH",
            "permission add jeux in tcp 22",
            "permission add jeux --member bob in tcp 1-1024",
            "service add \"Mon jeu\" tcp 22",
        ]:
            t.assertIn("accès sensible : ", needs_password(args))
            is_blocked(bob, 22)
        # Dans l'autre sens, ce n'est pas un accès à ce PC.
        run("permission add jeux out tcp 22", "permission add jeux out all")
        run("permission add jeux in SSH", user="root")
        reaches(bob, 22)
        run("device remove bob portable")
        needs_password(f"device add bob portable {BOB}")
        is_blocked(bob, 22)
        needs_password("member add jeux alice")
        # Renommer n'ouvre rien.
        run("group rename jeux parties", "group rename parties jeux")
        run("close jeux", f"device add bob portable {BOB}")

    with subtest("ouvrir un accès sensible demande le mot de passe à chaque fois"):
        for args in ["open jeux", "open jeux --member bob", "open jeux in SSH", "open jeux in tcp 22"]:
            needs_password(args)
        is_blocked(bob, 22, 8080)
        pc.wait_for_unit("getty@tty1.service")
        pc.wait_until_tty_matches("1", "login: ")
        pc.send_chars("owner\n")
        pc.wait_until_tty_matches("1", "Password: ")
        pc.send_chars("secret\n")
        pc.wait_until_succeeds("pgrep -u owner bash")

        on_tty("open jeux --for 1h", SENSITIVE_PROMPT)
        status, output = answer("faux")
        t.assertEqual(status, 1, output)
        t.assertIn("accès sensible : SSH", output)
        is_blocked(bob, 22)
        on_tty("open jeux --for 1h", SENSITIVE_PROMPT)
        status, output = answer("secret")
        t.assertEqual(status, 0, output)
        reaches(bob, 22, 8080)
        # Prolonger aussi.
        needs_password("open jeux --for 2h")
        t.assertLessEqual(group("jeux")["openings"][0]["seconds_left"], 3600)
        # Fermer, jamais.
        run("close jeux")
        is_blocked(bob, 22)

    with subtest("un accès sensible dure 8 h au maximum"):
        for lasting in ["--for 9h", "--for 8h1s", "--until-reboot"]:
            refused(f"open jeux {lasting}", "8 h au maximum", user="root")
        run("open jeux --for 8h", user="root")
        reaches(bob, 22)
        run("close jeux")

    with subtest("le mot de passe ne couvre pas ce qui est ajouté pendant l'attente"):
        on_tty("open jeux", SENSITIVE_PROMPT)
        run("permission add jeux in \"T3 Code\"")
        status, output = answer("secret")
        t.assertEqual(status, 1, output)
        t.assertIn("a élargi", output)
        is_blocked(bob, 22, 3773)
        run("permission remove jeux in \"T3 Code\"", "permission remove jeux in SSH")

    with subtest("une plage est jugée sur tous ses ports"):
        output = run("permission add jeux in tcp 3000-3999")
        t.assertIn("accès sensible : Bureau à distance, MySQL, T3 Code", output)
        needs_password("open jeux")
        needs_password("open jeux in tcp 3000-3999")
        run("open jeux in tcp 3500")
        reaches(bob, 3500)
        is_blocked(bob, 3773)
        run("permission remove jeux in tcp 3000-3999")
        is_blocked(bob, 3500)

    with subtest("une plage peut exclure des ports et des services"):
        dev = "tcp 3000-3999 --except \"T3 Code\" --except MySQL --except \"Bureau à distance\""
        output = run(f"permission add jeux in {dev} --except 3600-3700")
        t.assertEqual(output, "")
        run("open jeux --until-reboot")
        reaches(bob, 3500)
        is_blocked(bob, 3600, 3773)
        run(f"permission remove jeux in {dev} --except 3600-3700")
        is_blocked(bob, 3500)
        refused("permission add jeux in tcp 3773 --except \"T3 Code\"", "aucun port")
        refused("permission add jeux in tcp 1-9 --except Inconnu", "Aucun service « Inconnu »")

    with subtest("marquer est libre et raccourcit une ouverture en cours, retirer demande le mot de passe"):
        run("service mark \"Mon jeu\"")
        t.assertLessEqual(group("jeux")["openings"][0]["seconds_left"], 8 * 3600)
        reaches(bob, 8080)
        run("close jeux")
        needs_password("open jeux")
        for args in [
            "service unmark \"Mon jeu\"",
            "service unmark SSH",
            "service remove \"Mon jeu\" tcp 8080",
        ]:
            needs_password(args)
        needs_password("open jeux")
        on_tty("service unmark \"Mon jeu\"", "ne plus traiter")
        status, output = answer("secret")
        t.assertEqual(status, 0, output)
        run("open jeux")
        reaches(bob, 8080)

    with subtest("les services sont gardés après un redémarrage"):
        catalog = run("service list")
        t.assertIn("Mon jeu (TCP 8080, UDP 5000-5001)\n", catalog)
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        t.assertEqual(run("service list"), catalog)
        alice.wait_until_succeeds(http(22), timeout=60)
        is_blocked(bob, 8080)

    with subtest("une demande impossible est expliquée"):
        refused("permission add jeux in Inconnu", "Aucun service « Inconnu »")
        refused("close jeux in Inconnu", "Aucun service « Inconnu »")
        refused("service add SSH tcp 2222", "fourni avec Loquet")
        refused("service remove SSH", "fourni avec Loquet")
        refused("service add tcp udp 1", "Nom refusé")
        refused("service add Autre", "Il manque un argument", code=2)
        refused("permission add jeux in SSH --except 22", "Argument inattendu : --except", code=2)
        refused("open jeux in SSH --except 22", "Argument inattendu : --except", code=2)
  '';
}
