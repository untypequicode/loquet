# La coupure d'urgence, vérifiée avec du vrai trafic : alice est dans deux groupes
# permanents, bob dans un groupe limité ouvert.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) neighborAddress wireguard;
  inherit (wireguard) addresses keys;

  echo = import ./echo.nix;

  member = node: {
    imports = [
      node
      echo
    ];
    networking.firewall.trustedInterfaces = [ "wg0" ];
  };

  # Personne au bout : ce test regarde seulement si son tunnel tourne.
  importedConfig = ''
    [Interface]
    PrivateKey = ${keys.alice.private}
    Address = 10.95.0.2/32
    [Peer]
    PublicKey = ${keys.server.public}
    Endpoint = 192.168.1.99:51820
  '';

  permanent = ports: {
    link = "wg-friends";
    members.alice.devices.laptop.addresses = [ addresses.alice ];
    incoming.tcp = ports;
  };
in
{
  name = "loquet-lockdown";

  nodes = network.nodes // {
    alice = member network.nodes.alice;
    bob = member network.nodes.bob;

    pc = {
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
        groups.friends = permanent [
          80
          3600
        ];
        groups.family = permanent [ 3500 ];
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
      environment.etc."box.conf".text = importedConfig;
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

    def refused(args, explanation):
        status, output = pc.execute(loquet(args))
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)

    def http(host, port=80):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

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

    def probe_during(action):
        """Ce qu'alice a pu joindre, à tout instant, pendant l'action."""
        alice.succeed("rm -f /tmp/reached; touch /tmp/reached /tmp/probing")
        alice.execute(
            "while test -e /tmp/probing; do for port in 80 3500; do"
            f" (curl -sf -m 2 http://{PC}:$port/ && echo $port >> /tmp/reached) & done;"
            " sleep 0.1; done >/dev/null 2>&1 &"
        )
        action()
        alice.succeed("rm /tmp/probing; sleep 3")
        return set(alice.succeed("cat /tmp/reached").split())

    def nothing_passes():
        for machine, address in [(alice, ALICE), (bob, BOB)]:
            for port in [80, 3500, 8080]:
                machine.fail(http(PC, port))
            machine.fail(f"ping -c1 -W2 {PC}")
            pc.fail(http(address))
            pc.fail(f"ping -c1 -W2 {address}")

    def is_locked_down():
        t.assertIn("COUPURE D'URGENCE", run("status"))
        status = json.loads(run("status --json"))
        t.assertFalse(any(group["active"] or group["openings"] for group in status["groups"]))
        return status["lockdown"]

    def ask_on_tty(args, question):
        """Tape la commande dans la session de owner, sur une console sans bureau."""
        pc.succeed("rm -f /tmp/output /tmp/code")
        pc.send_chars("clear\n")
        pc.wait_until_succeeds("! grep -qa assword /dev/vcs1")
        pc.send_chars("LANG=fr_FR.UTF-8 loquet " + args + " 2>/tmp/output; echo $? >/tmp/code\n")
        pc.wait_until_tty_matches("1", question + r"[\s\S]*(Password|Mot de passe) ?:")

    def answer(password):
        pc.send_chars(f"{password}\n")
        pc.wait_until_succeeds("test -s /tmp/code", timeout=60)
        return int(pc.succeed("cat /tmp/code")), pc.succeed("cat /tmp/output")

    def lift_on_tty(password):
        ask_on_tty("lockdown --lift", "lever la coupure")
        return answer(password)

    start_all()
    for machine in [server, alice, bob, neighbor, pc]:
        machine.wait_for_unit("multi-user.target")
    alice.wait_until_succeeds(http(PC), timeout=60)

    run(
        "group add jeux",
        "member add jeux bob",
        f"device add bob portable {BOB}",
        "permission add jeux in tcp 8080",
        "permission add jeux in tcp 3600",
        "group add admin",
        "member add admin bob",
        "permission add admin in tcp 22",
        user="root",
    )

    with subtest("sans coupure, status le dit et il n'y a rien à lever"):
        t.assertNotIn("COUPURE", run("status"))
        t.assertIs(json.loads(run("status --json"))["lockdown"], False)
        refused("lockdown --lift", "Aucune coupure d'urgence")

    with subtest("couper arrête tout sans mot de passe, connexions en cours comprises"):
        run("open jeux --until-reboot")
        bob.wait_until_succeeds(http(PC, 8080), timeout=30)
        alice.succeed(http(PC, 3500))
        pc.succeed(http(ALICE), http(BOB))
        start_drip(alice)
        start_drip(bob)
        run("lockdown")
        t.assertFalse(drip_moves(alice))
        t.assertFalse(drip_moves(bob))
        nothing_passes()
        t.assertIs(is_locked_down(), True)
        # Le reste du réseau n'est pas concerné.
        pc.succeed("ping -c1 -W2 ${neighborAddress}")
        run("lockdown")

    with subtest("aucune ouverture n'est possible, et la commande dit pourquoi"):
        for args in ["open jeux", "open jeux --member bob in tcp 8080", "open friends"]:
            refused(args, "Coupure d'urgence en cours")
        # Un accès sensible est refusé avant de demander le mot de passe.
        refused("open admin", "Coupure d'urgence en cours")
        nothing_passes()

    with subtest("la coupure tient sans loquetd et quand le pare-feu est rechargé"):
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        def reload():
            for _ in range(5):
                pc.succeed("systemctl reload nftables", "sleep 0.3")
            pc.succeed("systemctl restart nftables", "sleep 5")
            pc.succeed("ip link show wg-friends")
        t.assertEqual(probe_during(reload), set())
        pc.succeed("systemctl start loquetd.socket")
        t.assertIs(is_locked_down(), True)

    with subtest("un changement de réseau ne lève pas la coupure"):
        def change_network():
            pc.succeed("ip address add 10.99.0.1/24 dev eth2", "sleep 8")
            pc.succeed("ip address del 10.99.0.1/24 dev eth2", "sleep 8")
        t.assertEqual(probe_during(change_network), set())
        t.assertIs(is_locked_down(), True)

    with subtest("la coupure tient après un arrêt brutal, sans moment d'ouverture"):
        def boot():
            pc.crash()
            pc.start()
            pc.wait_for_unit("multi-user.target")
            pc.wait_until_succeeds("ip link show wg-friends", timeout=60)
            pc.sleep(10)
        t.assertEqual(probe_during(boot), set())
        nothing_passes()
        t.assertIs(is_locked_down(), True)

    with subtest("un refus du mot de passe laisse tout coupé"):
        refused("lockdown --lift", "Mot de passe non donné ou refusé")
        pc.wait_for_unit("getty@tty1.service")
        pc.wait_until_tty_matches("1", "login: ")
        pc.send_chars("owner\n")
        pc.wait_until_tty_matches("1", "Password: ")
        pc.send_chars("secret\n")
        pc.wait_until_succeeds("pgrep -u owner bash")
        status, output = lift_on_tty("faux")
        t.assertEqual(status, 1, output)
        t.assertIn("Mot de passe non donné ou refusé", output)
        nothing_passes()
        t.assertIs(is_locked_down(), True)

    with subtest("avec le mot de passe, seuls les groupes permanents reviennent"):
        # Fermer reste possible pendant la coupure, et vaut après.
        run("close family")
        status, output = lift_on_tty("secret")
        t.assertEqual(status, 0, output)
        alice.wait_until_succeeds(http(PC), timeout=30)
        alice.fail(http(PC, 3500))
        pc.succeed(http(ALICE))
        bob.fail(http(PC, 8080))
        output = run("status")
        t.assertNotIn("COUPURE", output)
        t.assertIn("friends (permanent)\n", output)
        t.assertIn("family (permanent, fermé)\n", output)
        t.assertIn("jeux (éteint)\n", output)
        run("open family", "open jeux")
        alice.succeed(http(PC, 3500))
        bob.wait_until_succeeds(http(PC, 8080), timeout=30)

    with subtest("sans redémarrage non plus, les ouvertures ne reviennent pas"):
        run("lockdown")
        run("lockdown --lift", user="root")
        alice.succeed(http(PC), http(PC, 3500))
        bob.fail(http(PC, 8080))
        t.assertIn("jeux (éteint)\n", run("status"))
        # Un pare-feu rechargé, ou un redémarrage, ne la remet pas.
        pc.succeed("systemctl reload nftables")
        alice.succeed(http(PC))

    with subtest("couper l'emporte sur une ouverture qui attend son mot de passe"):
        ask_on_tty("open admin", "ouvrir un acc")
        run("lockdown")
        status, output = answer("secret")
        t.assertEqual(status, 1, output)
        t.assertIn("Coupure d'urgence en cours", output)
        t.assertIs(is_locked_down(), True)
        run("lockdown --lift", user="root")
        t.assertIn("admin (éteint)\n", run("status"))

    with subtest("couper marche quand le lien est arrêté"):
        pc.succeed("systemctl stop loquet-link-wg-friends")
        run("lockdown")
        pc.succeed("systemctl start loquet-link-wg-friends")
        # Le temps que le lien se connecte au serveur.
        pc.sleep(10)
        nothing_passes()
        run("lockdown --lift", user="root")
        alice.wait_until_succeeds(http(PC), timeout=30)

    with subtest("le tunnel d'un lien importé s'arrête, et rien ne le relance"):
        tunnel = "ip link show dev lq-box"
        run(
            "import /etc/box.conf",
            "group add boite",
            "group link boite lq-box",
            "member add boite carol",
            "device add carol tour 10.95.0.3",
            "permission add boite in tcp 8080",
            "open boite",
            user="root",
        )
        pc.wait_until_succeeds(tunnel, timeout=30)
        run("lockdown")
        pc.wait_until_fails(tunnel, timeout=30)
        pc.succeed("systemctl start loquet-refresh")
        pc.succeed("ip address add 10.99.0.1/24 dev eth2", "sleep 8")
        pc.succeed("ip address del 10.99.0.1/24 dev eth2", "systemctl restart nftables", "sleep 8")
        pc.fail(tunnel)
        t.assertIs(is_locked_down(), True)
        run("lockdown --lift", user="root")
        alice.wait_until_succeeds(http(PC), timeout=30)
        pc.fail(tunnel)

    with subtest("avec un disque plein, tout est coupé et la commande avertit"):
        pc.succeed(
            "systemctl stop loquetd.service",
            # La racine prend le seul fichier possible.
            "mount -t tmpfs -o nr_inodes=1 tmpfs /var/lib/loquet",
        )
        start_drip(alice)
        refused("lockdown", "ne tiendra pas après un redémarrage")
        t.assertFalse(drip_moves(alice))
        # Elle tient au moins jusque-là, même si loquetd et le pare-feu repartent.
        pc.succeed("systemctl stop loquetd.service", "systemctl restart nftables", "sleep 10")
        nothing_passes()
        t.assertIs(is_locked_down(), True)
        pc.succeed("systemctl stop loquetd.service", "umount /var/lib/loquet")
        run("lockdown")
        run("lockdown --lift", user="root")
        alice.wait_until_succeeds(http(PC), timeout=30)

    with subtest("si le disque ne peut pas être lu au démarrage, rien n'est ouvert"):
        pc.succeed(
            "systemctl stop loquetd.service nftables.service",
            "rm -r /run/loquetd",
            "mkdir -p /run/systemd/system",
            "printf '[Mount]\\nWhat=none\\nWhere=/var/lib/loquet\\nType=missing\\n'"
            " > /run/systemd/system/var-lib-loquet.mount",
            "systemctl daemon-reload",
        )
        def start():
            pc.succeed("systemctl start nftables", "sleep 10", "ip link show wg-friends")
        t.assertEqual(probe_during(start), set())
        # Le reste du pare-feu est en place.
        neighbor.fail(http("192.168.2.20"))
        pc.succeed(
            "rm /run/systemd/system/var-lib-loquet.mount",
            "systemctl daemon-reload",
            # systemd ne relance pas de lui-même un socket dont le service a échoué.
            "systemctl reset-failed",
            "systemctl restart loquetd.socket",
        )
        run("status")
        alice.wait_until_succeeds(http(PC), timeout=30)

    with subtest("après un redémarrage sans coupure, les groupes permanents sont là"):
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        alice.wait_until_succeeds(http(PC), timeout=60)
        alice.succeed(http(PC, 3500))
        t.assertIs(json.loads(run("status --json"))["lockdown"], False)

    with subtest("une demande mal écrite est expliquée et rend 2"):
        for args in ["lockdown --for 1h", "status --lift"]:
            status, output = pc.execute(loquet(args))
            t.assertEqual(status, 2, output)
            t.assertIn("Argument inattendu", output)
  '';
}
