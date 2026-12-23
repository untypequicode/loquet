# Les groupes limités, créés en ligne de commande, à côté d'un groupe permanent :
# alice est dans le permanent, bob n'entre que dans des groupes limités.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses addresses6 keys;

  echo = import ./echo.nix;

  member = node: {
    imports = [
      node
      echo
    ];
    networking.firewall.trustedInterfaces = [ "wg0" ];
  };
in
{
  name = "loquet-restricted-group";

  nodes = network.nodes // {
    alice = member network.nodes.alice;
    bob = member network.nodes.bob;

    pc = { pkgs, ... }: {
      imports = [
        network.nodes.pc
        echo
      ];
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
        groups.friends = {
          link = "wg-friends";
          members.alice.devices.laptop.addresses = [ addresses.alice ];
          incoming.tcp = [ 80 ];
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

    def loquet(args, user="owner"):
        return f"su {user} -c 'LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(args):
        return pc.succeed(loquet(args))

    def refused(args, explanation, user="owner"):
        status, output = pc.execute(loquet(args, user))
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)

    def groups():
        return {group["name"]: group for group in json.loads(run("status --json"))["groups"]}

    start_all()
    for machine in [server, alice, bob, pc]:
        machine.wait_for_unit("multi-user.target")

    with subtest("créer, renommer et supprimer un groupe"):
        run("group add jeux")
        run("group add temporaire")
        t.assertEqual(sorted(groups()), ["friends", "jeux", "temporaire"])
        t.assertFalse(groups()["jeux"]["active"])
        t.assertIn("jeux (éteint)\n", run("status"))
        run("group rename temporaire travail")
        t.assertEqual(sorted(groups()), ["friends", "jeux", "travail"])
        run("group remove travail")
        t.assertEqual(sorted(groups()), ["friends", "jeux"])
        refused("group add jeux", "existe déjà")
        refused("group remove travail", "Aucun groupe « travail »")

    PC, ALICE, BOB = "${addresses.pc}", "${addresses.alice}", "${addresses.bob}"

    def http(host, port=80):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def on_tty(command):
        """Tape la commande dans la session de owner, sur une console sans bureau."""
        pc.succeed("rm -f /tmp/output /tmp/code")
        pc.send_chars("clear\n")
        pc.wait_until_succeeds("! grep -qa assword /dev/vcs1")
        pc.send_chars(f"LANG=fr_FR.UTF-8 loquet {command} 2>/tmp/output; echo $? >/tmp/code\n")

    def answer(password):
        pc.wait_until_tty_matches("1", r"ajouter un membre[\s\S]*(Password|Mot de passe) ?:")
        pc.send_chars(f"{password}\n")
        pc.wait_until_succeeds("test -s /tmp/code", timeout=60)
        return int(pc.succeed("cat /tmp/code")), pc.succeed("cat /tmp/output")

    with subtest("ajouter un membre demande le mot de passe, même sans agent graphique"):
        pc.wait_for_unit("getty@tty1.service")
        pc.wait_until_tty_matches("1", "login: ")
        pc.send_chars("owner\n")
        pc.wait_until_tty_matches("1", "Password: ")
        pc.send_chars("secret\n")
        pc.wait_until_succeeds("pgrep -u owner bash")

        on_tty("member add jeux bob")
        status, output = answer("faux")
        t.assertEqual(status, 1, output)
        t.assertIn("Rien n'a changé", output)
        t.assertEqual(groups()["jeux"]["members"], [])

        on_tty("member add jeux bob")
        # Les autres demandes passent pendant que celle-ci attend.
        pc.wait_until_tty_matches("1", r"ajouter un membre[\s\S]*(Password|Mot de passe) ?:")
        pc.succeed("timeout 10 " + loquet("status"))
        # Même après la période d'inactivité de loquetd.
        pc.sleep(35)
        status, output = answer("secret")
        t.assertEqual(status, 0, output)
        t.assertEqual([m["name"] for m in groups()["jeux"]["members"]], ["bob"])

        # Redemandé à chaque fois.
        on_tty("member add jeux alice")
        status, output = answer("secret")
        t.assertEqual(status, 0, output)

    with subtest("abandonner la demande l'annule pour de bon"):
        on_tty("member add jeux dave")
        pc.wait_until_succeeds("pgrep -x pkcheck")
        pc.succeed("pkill -x loquet")
        # Plus rien n'attend le mot de passe, même si l'agent est encore là.
        pc.wait_until_fails("pgrep -x pkcheck", timeout=10)
        pc.succeed("pkill -x pkttyagent || true", "stty -F /dev/tty1 sane")

    with subtest("le mot de passe ne vaut pas pour un autre groupe du même nom"):
        run("group add ephemere")
        on_tty("member add ephemere dave")
        pc.wait_until_tty_matches("1", r"ajouter un membre[\s\S]*(Password|Mot de passe) ?:")
        run("group remove ephemere")
        run("group add ephemere")
        status, output = answer("secret")
        t.assertEqual(status, 1, output)
        t.assertIn("a été remplacé", output)
        t.assertEqual(groups()["ephemere"]["members"], [])
        run("group remove ephemere")

    with subtest("sans personne pour donner le mot de passe, rien ne change"):
        refused("member add jeux carol", "Mot de passe non donné ou refusé")
        t.assertEqual([m["name"] for m in groups()["jeux"]["members"]], ["alice", "bob"])

    with subtest("appareils, adresses, autorisations et membre de plusieurs groupes"):
        # Retirer, et changer le reste, ne demande rien : owner n'a pas de terminal ici.
        run(f"device add bob portable {BOB} ${addresses6.bob}")
        run("device add bob portable 192.0.2.9")
        run("device add bob fixe 192.0.2.10")
        run("device add alice laptop ${addresses.alice}")
        run("device remove bob portable 192.0.2.9")
        run("device remove bob fixe")
        run("permission add jeux in tcp 80")
        run("permission add jeux in tcp 8080")
        run("permission add jeux in udp 5000-5001")
        run("permission remove jeux in tcp 80")
        run("permission add jeux in tcp 80")
        run("permission add jeux --member bob in tcp 3500")
        run("permission add jeux --member bob out tcp 22")
        run("permission add jeux out tcp 443")
        t.assertEqual(groups()["jeux"]["outgoing"], {"only": {"tcp": [{"from": 443, "to": 443}], "udp": []}})
        # Retirer le dernier port sortant ne rouvre pas tout.
        run("permission remove jeux out tcp 443")
        t.assertEqual(groups()["jeux"]["outgoing"], {"only": {"tcp": [], "udp": []}})
        run("permission add jeux out all")
        run("group add travail")
        pc.succeed(loquet("member add travail bob", user="root"))
        t.assertEqual(groups()["travail"]["members"][0]["devices"], groups()["jeux"]["members"][1]["devices"])

    expected = (
        "jeux (éteint)\n"
        "  Membres\n"
        "    alice: laptop (${addresses.alice})\n"
        "    bob: portable (${addresses.bob}, ${addresses6.bob})\n"
        "      Entrant: TCP 3500\n"
        "      Sortant: TCP 22\n"
        "  Entrant\n"
        "    TCP 8080, 80\n"
        "    UDP 5000-5001\n"
        "  Sortant\n"
        "    tout\n"
    )

    with subtest("status affiche les groupes limités"):
        t.assertIn(expected, run("status"))

    def nothing_passes():
        alice.wait_until_succeeds(http(PC), timeout=60)
        # Le lien ne connaît que les membres de NixOS. On y fait passer bob, pour
        # que seul le filtrage puisse le bloquer.
        pc.succeed(
            "wg set wg-friends peer '${keys.server.public}'"
            f" allowed-ips {ALICE}/32,{BOB}/32",
            f"ip route replace {BOB} dev wg-friends",
        )
        # bob est bien là, joignable par les autres membres.
        alice.wait_until_succeeds(http(BOB), timeout=60)
        for port in [80, 3500, 8080]:
            bob.fail(http(PC, port))
            pc.fail(http(BOB, port))
        bob.fail(f"ping -c1 -W2 {PC}")
        pc.fail(f"ping -c1 -W2 {BOB}")
        # Le groupe permanent laisse passer le port 80 d'alice, et rien de « jeux ».
        alice.fail(http(PC, 8080))

    with subtest("aucun trafic ne passe par un groupe éteint"):
        nothing_passes()

    with subtest("après un redémarrage, les groupes sont là, toujours éteints"):
        before = groups()
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        t.assertEqual(groups(), before)
        t.assertIn(expected, run("status"))
        nothing_passes()

    with subtest("les groupes de NixOS refusent toute modification"):
        before = groups()["friends"]
        for args in [
            "group rename friends amis",
            "group remove friends",
            "member remove friends alice",
            "permission add friends in tcp 22",
            "permission remove friends in tcp 80",
        ]:
            refused(args, "déclaré dans la config NixOS")
        pc.succeed(loquet("group add copie"))
        refused("group rename copie friends", "existe déjà")
        refused("group add friends", "existe déjà")
        refused("member add friends bob", "déclaré dans la config NixOS", user="root")
        run("group remove copie")
        t.assertEqual(groups()["friends"], before)
        # Un membre qui n'existe que dans la config NixOS.
        run("member remove jeux alice")
        refused("device add alice telephone 192.0.2.11", "déclaré dans la config NixOS")

    with subtest("retirer un membre rappelle de supprimer sa config"):
        output = run("member remove jeux bob")
        t.assertEqual(
            output,
            "Pense à supprimer la config de « bob » sur le serveur WireGuard."
            " Ce membre est encore dans : travail.\n",
        )
        output = run("group remove travail")
        t.assertEqual(output, "Pense à supprimer la config de « bob » sur le serveur WireGuard.\n")
        refused("device add bob portable 192.0.2.9", "Aucun membre « bob »")

    with subtest("une demande mal écrite est expliquée et rend 2"):
        for args, explanation in [
            ("group add", "Il manque un argument"),
            ("device add bob portable 10.0.0.0/8", "Adresse IP invalide : 10.0.0.0/8"),
            ("permission add jeux in tcp 0", "Port invalide : 0"),
            ("permission add jeux in tcp 90-80", "Port invalide : 90-80"),
            ("permission add jeux in all", "Argument inattendu : all"),
            ("group destroy jeux", "Commande inconnue : group destroy"),
        ]:
            status, output = pc.execute(loquet(args))
            t.assertEqual(status, 2, output)
            t.assertIn(explanation, output)
        refused("group add \" jeux\"", "Nom refusé")
  '';
}
