# Ouvrir et fermer des accès, vérifié avec du vrai trafic : alice est dans un
# groupe permanent, alice et bob sont dans des groupes limités.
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

  link = {
    # Une clé de test : un vrai secret n'irait pas dans le Nix store.
    privateKeyFile = "/etc/wg-friends.key";
    server = {
      publicKey = keys.server.public;
      inherit (wireguard) endpoint;
    };
  };
in
{
  name = "loquet-openings";

  nodes = network.nodes // {
    alice = member network.nodes.alice;
    bob = member network.nodes.bob;

    pc = {
      imports = [
        network.nodes.pc
        echo
      ];
      services.loquet = {
        links.wg-friends = link // {
          addresses = [
            addresses.pc
            addresses6.pc
          ];
        };
        groups.friends = {
          link = "wg-friends";
          members.alice.devices.laptop.addresses = [ addresses.alice ];
          incoming.tcp = [
            80
            3500
          ];
        };
      };
      environment.etc."wg-friends.key" = {
        text = keys.pc.private;
        mode = "0400";
      };

      specialisation = {
        fewer-incoming.configuration.services.loquet.groups.friends.incoming.tcp = lib.mkForce [ 80 ];
        two-links.configuration.services.loquet.links.wg-other = link // {
          addresses = [ "10.91.0.2" ];
        };
      };
    };
  };

  testScript = ''
    import json

    PC, PC6 = "${addresses.pc}", "[${addresses6.pc}]"
    ALICE, BOB, BOB6 = "${addresses.alice}", "${addresses.bob}", "[${addresses6.bob}]"

    def loquet(args, user="owner"):
        return f"su {user} -c 'LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="owner"):
        for args in commands:
            output = pc.succeed(loquet(args, user))
        return output

    def refused(args, explanation, code=1):
        status, output = pc.execute(loquet(args))
        t.assertEqual(status, code, output)
        t.assertIn(explanation, output)

    def group(name):
        groups = json.loads(run("status --json"))["groups"]
        return next(group for group in groups if group["name"] == name)

    def seconds_left(name):
        [opening] = group(name)["openings"]
        return opening["seconds_left"]

    def http(host, port):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def udp(host, port):
        return f"echo hello | socat -t2 - UDP:{host}:{port} | grep hello"

    def start_drip(machine):
        """Une connexion qui reçoit des données de ce PC sans arrêt."""
        machine.execute("pkill socat; rm -f /tmp/drip")
        machine.execute(f"socat -u TCP:{PC}:3600 CREATE:/tmp/drip >/dev/null 2>&1 &")
        machine.wait_until_succeeds("test -s /tmp/drip", timeout=30)
        t.assertTrue(drip_moves(machine))

    def drip_moves(machine):
        size = "stat -c %s /tmp/drip"
        before = machine.succeed(size)
        machine.succeed("sleep 3")
        return machine.succeed(size) != before

    def bob_is_blocked():
        for port in [80, 3500, 8080]:
            bob.fail(http(PC, port))
        pc.fail(http(BOB, 80))
        bob.fail(f"ping -c1 -W2 {PC}")

    start_all()
    for machine in [server, alice, bob, pc]:
        machine.wait_for_unit("multi-user.target")
    alice.wait_until_succeeds(http(PC, 80), timeout=60)

    run(
        "group add jeux",
        "member add jeux alice",
        "member add jeux bob",
        f"device add alice laptop {ALICE}",
        f"device add bob portable {BOB} ${addresses6.bob}",
        "permission add jeux in tcp 8080",
        "permission add jeux in tcp 3600",
        "permission add jeux --member bob in tcp 3500",
        "group add travail",
        "member add travail bob",
        "permission add travail in udp 5000",
        user="root",
    )

    with subtest("ouvrir un membre laisse les autres bloqués, et dure 2 h"):
        bob_is_blocked()
        run("open jeux --member bob")
        for host in [PC, PC6]:
            bob.wait_until_succeeds(http(host, 8080), timeout=30)
            bob.succeed(http(host, 3500))
            bob.fail(http(host, 80))
        pc.succeed(http(BOB, 80), http(BOB6, 80), f"ping -c1 -W2 {BOB}")
        alice.fail(http(PC, 8080))
        t.assertTrue(7100 < seconds_left("jeux") <= 7200)
        t.assertTrue(group("jeux")["active"])
        t.assertFalse(group("travail")["active"])
        output = run("status")
        t.assertIn("jeux (ouvert en partie)\n", output)
        t.assertRegex(output, r"  Ouvertures\n    bob, encore (2 h|1 h 59 min)\n")

    with subtest("les autorisations des groupes actifs s'additionnent"):
        bob.fail(udp(PC, 5000))
        run("open travail")
        bob.succeed(udp(PC, 5000), http(PC, 8080))
        run("close travail")
        bob.fail(udp(PC, 5000))
        bob.succeed(http(PC, 8080))

    with subtest("ouvrir un groupe l'ouvre à tous ses membres"):
        run("open jeux --for 1h30")
        alice.succeed(http(PC, 8080))
        alice.fail(http(PC, 3600 + 1), http(PC, 5001))
        bob.succeed(http(PC, 3500))
        t.assertRegex(run("status"), r"jeux \(ouvert, encore 1 h (30|29) min\)\n")
        refused("close jeux --member bob", "ouverture plus large")
        run("close jeux", "close jeux")
        t.assertIn("jeux (éteint)\n", run("status"))
        bob_is_blocked()
        alice.fail(http(PC, 8080))

    with subtest("ouvrir une seule autorisation à un membre"):
        run("open jeux --member bob in tcp 8080 --until-reboot")
        bob.succeed(http(PC, 8080))
        bob.fail(http(PC, 3500))
        bob.fail(f"ping -c1 -W2 {PC}")
        pc.fail(http(BOB, 80))
        alice.fail(http(PC, 8080))
        t.assertIsNone(seconds_left("jeux"))
        t.assertIn("    bob, Entrant TCP 8080, jusqu'au redémarrage\n", run("status"))
        refused("open jeux --member bob in tcp 22", "autorisation n'existe pas")
        # 3500 n'est permis qu'à bob.
        refused("open jeux in tcp 3500", "autorisation n'existe pas")
        run("close jeux --member bob")
        bob_is_blocked()

    with subtest("fermer coupe la connexion en cours, sans toucher aux autres"):
        run("open jeux --member alice", "open jeux --member bob")
        start_drip(alice)
        start_drip(bob)
        run("close jeux --member bob")
        t.assertFalse(drip_moves(bob))
        t.assertTrue(drip_moves(alice))

    with subtest("retirer un membre ou une autorisation coupe la connexion en cours"):
        run("open jeux")
        start_drip(bob)
        run("member remove jeux bob")
        t.assertFalse(drip_moves(bob))
        t.assertTrue(drip_moves(alice))
        run("permission remove jeux in tcp 3600")
        t.assertFalse(drip_moves(alice))
        alice.succeed(http(PC, 8080))

    with subtest("un changement sur un groupe actif prend effet tout de suite"):
        run("member add jeux bob", user="root")
        bob.succeed(http(PC, 8080))
        bob.fail(http(PC, 3500))
        run("permission add jeux in tcp 3500")
        bob.succeed(http(PC, 3500))
        run(f"device remove bob portable {BOB}")
        bob.fail(http(PC, 3500))
        run(f"device add bob portable {BOB}", "group rename jeux parties")
        bob.succeed(http(PC, 3500))
        run("group rename parties jeux", "permission add jeux in tcp 3600")
        # Un groupe recréé sous le même nom ne reprend pas l'ouverture.
        run("group add bref", "open bref", "group remove bref", "group add bref")
        t.assertFalse(group("bref")["active"])
        run("close jeux")

    with subtest("l'expiration a lieu sans loquetd, connexion en cours comprise"):
        run("open jeux --member bob --for 25s")
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        start_drip(bob)
        pc.sleep(25)
        t.assertFalse(drip_moves(bob))
        bob.fail(http(PC, 8080))
        pc.succeed("systemctl start loquetd.socket")
        t.assertFalse(group("jeux")["active"])

    with subtest("après un rechargement du pare-feu, le temps restant est gardé"):
        run("open jeux --for 60s", "close friends")
        before = seconds_left("jeux")
        pc.succeed("systemctl reload nftables")
        bob.succeed(http(PC, 8080))
        alice.fail(http(PC, 80))
        t.assertLessEqual(seconds_left("jeux"), before)
        # Relancer nftables relance aussi le lien.
        pc.succeed("systemctl stop loquetd.socket loquetd.service", "systemctl restart nftables")
        bob.wait_until_succeeds(http(PC, 8080), timeout=30)
        alice.fail(http(PC, 80))
        pc.sleep(60)
        bob.fail(http(PC, 8080))
        pc.succeed("systemctl start loquetd.socket")

    with subtest("un groupe permanent fermé le reste jusqu'à sa réouverture"):
        t.assertIn("friends (permanent, fermé)\n", run("status"))
        t.assertFalse(group("friends")["active"])
        run("open friends in tcp 3500")
        alice.succeed(http(PC, 3500))
        alice.fail(http(PC, 80))
        run("open friends")
        alice.succeed(http(PC, 80))
        t.assertIn("friends (permanent)\n", run("status"))
        t.assertEqual(group("friends")["openings"], [])
        refused("open friends --for 1h", "déjà ouvert")
        refused("close friends --member alice", "ouverture plus large")

    with subtest("reculer l'horloge ne prolonge pas une ouverture"):
        run("open jeux --for 40s")
        pc.succeed("date -s '1 hour ago'")
        bob.succeed(http(PC, 8080))
        pc.sleep(42)
        bob.fail(http(PC, 8080))
        pc.succeed("date -s '1 hour'")

    # La veille ne se teste pas ici : QEMU ne se réveille pas. À vérifier sur un portable.

    with subtest("un changement de la config NixOS s'applique aux ouvertures"):
        switch = "/run/booted-system/specialisation/{}/bin/switch-to-configuration test >&2"
        run("close friends", "open friends in tcp 3500", "open friends in tcp 80")
        alice.succeed(http(PC, 3500), http(PC, 80))
        pc.succeed(switch.format("fewer-incoming"))
        alice.wait_until_fails(http(PC, 3500), timeout=30)
        alice.succeed(http(PC, 80))

        # Avec deux liens, un groupe doit dire lequel il utilise.
        pc.succeed(switch.format("two-links"))
        refused("open jeux", "loquet group link")
        refused("group link jeux wg-typo", "Aucun lien « wg-typo »")
        run("group link jeux wg-friends", "open jeux")
        bob.wait_until_succeeds(http(PC, 8080), timeout=30)

    with subtest("après un redémarrage, rien n'est ouvert et le permanent est actif"):
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        alice.wait_until_succeeds(http(PC, 80), timeout=60)
        bob_is_blocked()
        t.assertIn("jeux (éteint)\n", run("status"))
        t.assertIn("friends (permanent)\n", run("status"))

    with subtest("une demande impossible est expliquée"):
        refused("open inconnu", "Aucun groupe « inconnu »")
        refused("open jeux --member carol", "n'est pas membre")
        for duration in ["2", "0h", "1x", "h", "99999999999999999999h"]:
            refused(f"open jeux --for {duration}", f"Durée invalide : {duration}", code=2)
        refused("open jeux --for 1h --until-reboot", "Argument inattendu : --until-reboot", code=2)
        refused("close jeux --for 1h", "Argument inattendu : --for", code=2)
  '';
}
