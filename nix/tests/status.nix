{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) neighborAddress wireguard;
in
{
  name = "loquet-status";
  inherit (network) nodes;

  testScript = ''
    import json

    def loquet(args, user="owner", env="LANG=fr_FR.UTF-8"):
        return f"su {user} -c '{env} loquet {args} 2>&1'"

    start_all()
    pc.wait_for_unit("multi-user.target")

    with subtest("les membres se joignent par le serveur, le PC joint son réseau local"):
        server.wait_for_unit("multi-user.target")
        alice.wait_until_succeeds("ping -c1 -W2 ${wireguard.addresses.bob}", timeout=60)
        bob.succeed("ping -c1 -W2 ${wireguard.addresses.alice}")
        pc.wait_until_succeeds("ping -c1 -W2 ${neighborAddress}", timeout=60)

    with subtest("sans filtrage, un membre joint le PC et son réseau local"):
        # Preuve que les blocages testés ailleurs viendront bien de Loquet.
        pc.succeed(
            "sysctl -w net.ipv4.ip_forward=1",
            "ip link add wg-test type wireguard",
            "echo '${wireguard.keys.pc.private}' > /tmp/key",
            "wg set wg-test private-key /tmp/key peer '${wireguard.keys.server.public}'"
            " endpoint ${wireguard.endpoint} allowed-ips 10.90.0.0/24 persistent-keepalive 1",
            "ip address add ${wireguard.addresses.pc}/24 dev wg-test",
            "ip link set wg-test up",
        )
        alice.wait_until_succeeds("ping -c1 -W2 ${wireguard.addresses.pc}", timeout=60)
        alice.succeed("ping -c1 -W2 ${neighborAddress}")
        pc.succeed("ip link del wg-test", "rm /tmp/key", "sysctl -w net.ipv4.ip_forward=0")

    with subtest("un compte autorisé voit qu'il n'y a aucun groupe"):
        t.assertEqual(pc.succeed(loquet("status")), "Aucun groupe.\n")

    with subtest("la langue du système est suivie, l'anglais sert de repli"):
        t.assertEqual(pc.succeed("su - owner -c 'loquet status'"), "Aucun groupe.\n")
        for env, expected in [
            ("LANG=en_US.UTF-8", "No groups.\n"),
            ("LANG=de_DE.UTF-8", "No groups.\n"),
            ("LANG=C", "No groups.\n"),
            ("LANG=en_US.UTF-8 LC_ALL=fr_CA.UTF-8", "Aucun groupe.\n"),
            ("LANG=fr_FR.UTF-8 LC_ALL=", "Aucun groupe.\n"),
        ]:
            t.assertEqual(pc.succeed(loquet("status", env=env)), expected, env)

    with subtest("status --json donne le même JSON dans toutes les langues"):
        for env in ["LANG=fr_FR.UTF-8", "LANG=en_US.UTF-8"]:
            t.assertEqual(json.loads(pc.succeed(loquet("status --json", env=env))), {"lockdown": False, "groups": []})

    with subtest("une commande inconnue est expliquée et rend 2"):
        status, output = pc.execute(loquet("ouvrir"))
        t.assertEqual(status, 2)
        t.assertIn("Commande inconnue : ouvrir", output)
        t.assertIn("loquet status", pc.succeed(loquet("--help")))

    with subtest("un compte non autorisé est refusé, root est accepté"):
        status, output = pc.execute(loquet("status", user="stranger"))
        t.assertEqual(status, 1)
        t.assertIn("services.loquet.users", output)
        t.assertEqual(pc.succeed(loquet("status", user="root")), "Aucun groupe.\n")

    with subtest("une option inconnue est expliquée dans la langue du système"):
        status, output = pc.execute(loquet("status --jsn"))
        t.assertEqual(status, 2)
        t.assertIn("Argument inattendu : --jsn", output)
        _, output = pc.execute(loquet("status --json=oui"))
        t.assertIn("Argument inattendu : oui\n", output)

    with subtest("loquetd s'arrête après une période d'inactivité et repart au besoin"):
        pc.succeed(loquet("status"))
        pc.succeed("systemctl is-active loquetd.service")
        pid = pc.succeed("systemctl show -P MainPID loquetd.service").strip()
        memory = pc.succeed(f"grep -E '^(Rss|Pss|Private_Dirty):' /proc/{pid}/smaps_rollup")
        print("MESURE loquetd :", " ".join(memory.split()))
        pc.wait_until_succeeds(
            "test \"$(systemctl show -P ActiveState loquetd.service)\" = inactive", timeout=90
        )
        t.assertEqual(pc.succeed(loquet("status")), "Aucun groupe.\n")

    with subtest("un client muet ne bloque pas les autres"):
        pc.succeed("sleep 60 | nc -U /run/loquet/loquetd.sock >&2 &")
        pc.succeed("timeout 20 " + loquet("status"))

    with subtest("un client qui envoie au compte-gouttes ne bloque pas les autres"):
        pc.succeed("(while sleep 1; do printf x || break; done) | nc -U /run/loquet/loquetd.sock >&2 &")
        pc.succeed("timeout 20 " + loquet("status"))

    with subtest("un service coupé est expliqué"):
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        status, output = pc.execute(loquet("status"))
        t.assertEqual(status, 1)
        t.assertIn("services.loquet.enable", output)
  '';
}
