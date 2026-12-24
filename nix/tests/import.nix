# Importer une config WireGuard, comme celle d'une Freebox, sur un PC dont la config
# NixOS ne déclare aucun lien. Tout est vérifié avec du vrai trafic.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) neighborAddress serverAddress wireguard;
  inherit (wireguard) addresses addresses6 keys;

  # Sans valeur, réservée à ce test.
  presharedKey = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=";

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
  name = "loquet-import";

  nodes = network.nodes // {
    alice = member network.nodes.alice;
    bob = member network.nodes.bob;

    server = {
      imports = [
        network.nodes.server
        echo
      ];
      networking.firewall.allowedTCPPorts = [ 80 ];
      environment.etc."preshared.key".text = presharedKey;
    };

    pc = {
      imports = [
        network.nodes.pc
        echo
      ];
      # Pour qu'un membre bloqué vers le réseau local le soit par Loquet.
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
      environment.etc."secrets".text = ''
        ${keys.pc.private}
        ${presharedKey}
      '';
    };
  };

  testScript = ''
    import base64
    import json

    PC, PC6 = "${addresses.pc}", "[${addresses6.pc}]"
    ALICE, BOB = "${addresses.alice}", "${addresses.bob}"
    KEY, PSK, SERVER = "${keys.pc.private}", "${presharedKey}", "${keys.server.public}"

    CONFIG = f"""\
    # Exportée par la box
    [Interface]
    PrivateKey = {KEY}
    Address = {PC}/24, ${addresses6.pc}/64
    MTU = 1360
    DNS = 192.0.2.53
    PreUp = touch /tmp/hook-pre-up
    PostUp = touch /tmp/hook-post-up; echo {KEY}
    PreDown = touch /tmp/hook-pre-down
    PostDown = touch /tmp/hook-post-down

    [Peer]
    PublicKey = {SERVER}
    PresharedKey = {PSK}
    Endpoint = ${wireguard.endpoint}
    AllowedIPs = 0.0.0.0/0, ::/0
    """

    def loquet(args, user="owner"):
        return f"su {user} -c 'cd /home/owner; LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def without_secret(output):
        # Même un morceau de clé est de trop.
        for secret in [KEY, PSK]:
            for start in range(0, len(secret) - 8):
                t.assertNotIn(secret[start:start + 8], output)
        return output

    def run(*commands, user="owner"):
        for args in commands:
            output = without_secret(pc.succeed(loquet(args, user)))
        return output

    def refused(args, explanation):
        status, output = pc.execute(loquet(args))
        without_secret(output)
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)

    def write(name, content):
        if isinstance(content, str):
            content = content.encode()
        content = base64.b64encode(content).decode()
        path = f"/home/owner/{name}"
        pc.succeed(f"echo '{content}' | base64 -d > '{path}'; chown owner '{path}'; chmod 600 '{path}'")

    def group(name):
        groups = json.loads(run("status --json"))["groups"]
        return next(group for group in groups if group["name"] == name)

    def http(host, port):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def tunnel_is(up):
        check = pc.wait_until_succeeds if up else pc.wait_until_fails
        check("ip link show dev lq-freebox", timeout=30)

    def start_drip(machine):
        """Une connexion qui reçoit des données de ce PC sans arrêt."""
        machine.execute("pkill socat; rm -f /tmp/drip")
        machine.execute(f"socat -u TCP:{PC}:3600 CREATE:/tmp/drip >/dev/null 2>&1 &")
        machine.wait_until_succeeds("test -s /tmp/drip", timeout=30)
        t.assertTrue(drip_moves(machine))

    def drip_moves(machine):
        size = "stat -c %s /tmp/drip"
        before = machine.succeed(size)
        machine.succeed("sleep 2")
        return machine.succeed(size) != before

    start_all()
    for machine in [server, alice, bob, pc]:
        machine.wait_for_unit("multi-user.target")
    # Sans la bonne clé partagée, ce PC ne joint personne.
    server.succeed("wg set wg0 peer ${keys.pc.public} preshared-key /etc/preshared.key")
    dns_before = pc.succeed("cat /etc/resolv.conf")

    with subtest("un fichier mal formé est refusé sans montrer la clé"):
        for content, explanation in [
            ("", "ne contient pas PrivateKey"),
            (CONFIG.replace("PrivateKey = ", "PrivateKey "), "Ligne 3 illisible"),
            (CONFIG.replace("PrivateKey = ", ""), "Ligne 3 illisible"),
            (CONFIG.replace("PrivateKey = ", "Clef = "), "Ligne 3 illisible"),
            (CONFIG.replace("[Interface]", f"[{KEY}]"), "Ligne 2 illisible"),
            (CONFIG.replace(f"{KEY}\nAddress", f"{KEY[:-1]}\nAddress"), "Ligne 3 : PrivateKey"),
            (CONFIG.replace(f"{KEY}\nAddress", f"{KEY}A\nAddress"), "Ligne 3 : PrivateKey"),
            (CONFIG.replace(PSK, PSK[:-1]), "Ligne 14 : PresharedKey"),
            (CONFIG.replace(SERVER, KEY + KEY), "Ligne 13 : PublicKey"),
            (CONFIG.replace("Address = ", f"Address = {KEY}, "), "Ligne 4 : Address"),
            (CONFIG.replace("1360", KEY), "Ligne 5 : MTU"),
            (CONFIG.replace("${wireguard.endpoint}", KEY), "Ligne 15 : Endpoint"),
            (CONFIG.replace("Endpoint = ", "# "), "ne contient pas Endpoint"),
            (CONFIG + f"[Peer]\nPublicKey = {KEY}\n", "Ligne 17 : un deuxième serveur"),
            (CONFIG.encode() + b"\xff" + KEY.encode(), "UTF-8"),
        ]:
            write("mauvais.conf", content)
            refused("import mauvais.conf", explanation)
        refused("import absent.conf", "absent.conf")
        t.assertNotIn("lq-", pc.succeed("ip link"))

    with subtest("un nom d'interface impossible est refusé avec la solution"):
        write("Ma Freebox (1).conf", CONFIG)
        refused("import \"Ma Freebox (1).conf\"", "--name")

    with subtest("l'import dit ce qui est gardé et retiré, sans montrer les clés"):
        write("freebox.conf", CONFIG)
        pc.execute("(until test -e /tmp/seen; do cat /proc/[0-9]*/cmdline || true; done > /tmp/cmdlines 2>/dev/null &)")
        output = run("import freebox.conf")
        pc.succeed("touch /tmp/seen; grep -qa freebox.conf /tmp/cmdlines")
        t.assertIn("lq-freebox", output)
        kept, removed = output.split("Retiré")
        for detail in [f"{PC}, ${addresses6.pc}", "1360", "192.0.2.53", "${wireguard.endpoint}", "PresharedKey", "25 s"]:
            t.assertIn(detail, kept)
        for detail in ["PreUp", "PostUp", "PreDown", "PostDown", "jamais exécuté"]:
            t.assertIn(detail, removed)
        # Sans terminal, le fichier d'origine reste là, et c'est dit.
        t.assertIn("/home/owner/freebox.conf", output)
        pc.succeed("test -s /home/owner/freebox.conf")
        refused("import freebox.conf", "existe déjà")

    with subtest("aucun groupe ouvert : le tunnel est arrêté"):
        run("group add jeux", "permission add jeux in tcp 80", "permission add jeux in tcp 3600")
        run("member add jeux alice", user="root")
        run(f"device add alice laptop {ALICE} ${addresses6.alice}")
        # Le lien arrêté compte déjà.
        refused("device add alice tour ${serverAddress}", "serveur WireGuard")
        refused(f"device add alice tour {PC}", "adresse de ce PC")
        tunnel_is(up=False)
        alice.fail(http(PC, 80))

    with subtest("ouvrir démarre le tunnel, pour les seuls membres"):
        # Le fichier d'origine ne sert plus.
        pc.succeed("rm /home/owner/freebox.conf")
        run("open jeux")
        for host in [PC, PC6]:
            alice.wait_until_succeeds(http(host, 80), timeout=60)
        alice.fail(http(PC, 8080))
        pc.succeed(http(ALICE, 8080))
        bob.fail(http(PC, 80))
        pc.fail(http(BOB, 80))
        alice.fail("ping -c1 -W2 ${neighborAddress}")
        t.assertIn("mtu 1360", pc.succeed("ip link show dev lq-freebox"))
        t.assertEqual(group("jeux")["link"], "lq-freebox")

    with subtest("le reste du trafic et le DNS gardent leur chemin"):
        t.assertEqual(pc.succeed(http("${serverAddress}", 80)), "192.168.1.20")
        pc.succeed("ping -c1 -W2 ${neighborAddress}")
        t.assertEqual(pc.succeed("cat /etc/resolv.conf"), dns_before)

    with subtest("un membre ajouté ou retiré ne coupe pas les autres"):
        start_drip(alice)
        run("member add jeux bob", user="root")
        run(f"device add bob portable {BOB}")
        bob.wait_until_succeeds(http(PC, 80), timeout=30)
        pc.succeed(http(BOB, 80))
        t.assertTrue(drip_moves(alice))
        run("member remove jeux bob")
        bob.fail(http(PC, 80))
        t.assertTrue(drip_moves(alice))

    with subtest("un lien importé n'est jamais actif sans filtrage"):
        # On fait passer bob par le tunnel : seul le filtrage peut le bloquer.
        def let_bob_in():
            pc.succeed(
                f"wg set lq-freebox peer '{SERVER}' allowed-ips {ALICE}/32,{BOB}/32",
                f"ip route replace {BOB} dev lq-freebox",
            )
        def only_alice():
            alice.wait_until_succeeds(http(PC, 80), timeout=30)
            let_bob_in()
            bob.fail(http(PC, 80), f"ping -c1 -W2 {PC}")
            pc.fail(http(BOB, 80))
        only_alice()
        pc.succeed("systemctl stop loquetd.service", "systemctl reload nftables")
        only_alice()
        pc.succeed("systemctl restart nftables")
        tunnel_is(up=True)
        only_alice()
        pc.succeed("systemctl stop loquetd.socket loquetd.service", "systemctl stop nftables")
        pc.fail("ip link show dev lq-freebox")
        pc.succeed("systemctl start nftables")
        tunnel_is(up=True)
        only_alice()

    with subtest("fermer arrête le tunnel, rouvrir le relance"):
        run("close jeux")
        tunnel_is(up=False)
        alice.fail(http(PC, 80))
        for _ in range(3):
            run("open jeux", "close jeux")
        run("open jeux")
        alice.wait_until_succeeds(http(PC, 80), timeout=60)
        run("close jeux")
        tunnel_is(up=False)

    with subtest("à l'expiration, le tunnel s'arrête et loquetd ne reste pas en marche"):
        run("open jeux --for 40s")
        alice.wait_until_succeeds(http(PC, 80), timeout=30)
        pc.wait_until_succeeds(
            "test \"$(systemctl show -P ActiveState loquetd.service)\" = inactive", timeout=39
        )
        tunnel_is(up=False)
        alice.fail(http(PC, 80))
        pc.wait_until_succeeds(
            "test \"$(systemctl show -P ActiveState loquetd.service)\" = inactive", timeout=60
        )
        # Prolonger repousse l'arrêt.
        run("open jeux --for 5s", "open jeux --for 1h")
        pc.sleep(10)
        alice.wait_until_succeeds(http(PC, 80), timeout=30)
        run("close jeux", "open jeux --for 30s")
        alice.wait_until_succeeds(http(PC, 80), timeout=20)
        start_drip(alice)
        run("extend jeux --for 1h")
        pc.sleep(35)
        t.assertTrue(drip_moves(alice))

    with subtest("après un redémarrage, le lien est là, arrêté"):
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        tunnel_is(up=False)
        alice.fail(http(PC, 80))
        run("open jeux")
        alice.wait_until_succeeds(http(PC, 80), timeout=60)

    def on_terminal(name, answer):
        write(name, CONFIG)
        return without_secret(pc.succeed(
            f"printf '{answer}\\n' | script -qec \"{loquet(f'import {name}')}\" /dev/null"
        ))

    with subtest("sur un terminal, supprimer l'original est proposé, non par défaut"):
        t.assertIn("[o/N]", on_terminal("garde.conf", ""))
        pc.succeed("test -s /home/owner/garde.conf")
        on_terminal("efface.conf", "o")
        pc.fail("test -e /home/owner/efface.conf")

    with subtest("un second lien ne change pas celui des groupes déjà là"):
        t.assertEqual(group("jeux")["link"], "lq-freebox")
        alice.succeed(http(PC, 80))
        run("group add travail")
        refused("open travail", "ne sait pas par quel lien")
        refused("group link travail lq-absent", "Aucun lien « lq-absent »")
        run("close jeux", "group link jeux lq-garde", "open jeux")
        alice.wait_until_succeeds(http(PC, 80), timeout=60)
        tunnel_is(up=False)
        t.assertIn("lq-garde", pc.succeed("ip link"))

    with subtest("un accès sensible par un lien importé demande le mot de passe"):
        run("close jeux", "permission add jeux in tcp 22")
        refused("open jeux", "Mot de passe non donné")
        tunnel_is(up=False)
        run("permission remove jeux in tcp 22", "open jeux")

    with subtest("retirer un lien ferme les groupes qui l'utilisent"):
        output = run("link remove lq-garde")
        pc.wait_until_fails("ip link show dev lq-garde", timeout=30)
        t.assertFalse(group("jeux")["active"])
        alice.fail(http(PC, 80))
        refused("link remove lq-garde", "Aucun lien")

    with subtest("les clés ne sont nulle part en clair"):
        # Le motif est lu dans un fichier : il n'apparaît pas dans la recherche.
        pc.fail("grep -raFf /etc/secrets /var/lib /run/loquetd /tmp")
        pc.fail("journalctl --no-pager -o export | grep -aFf /etc/secrets")
        pc.fail("ls /tmp/hook-*")
  '';
}
