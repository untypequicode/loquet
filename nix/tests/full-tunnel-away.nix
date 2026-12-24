# Un lien qui démarre loin de la maison et s'arrête au retour (`startAwayFrom`). La box du
# café a la même adresse que celle de la maison : seule leur adresse MAC les distingue.
#
#   pc ── maison (VLAN 1) ── box ───┐
#    └── café (VLAN 3) ──── cafe ───┴── Internet (VLAN 2) ── maison (serveur WireGuard), web
{ lib, loquetModule }:

let
  internet = import ./internet.nix { inherit lib loquetModule; };
  inherit (internet) addresses keys;

  homeMac = "02:00:00:00:00:01";

  # Le même réseau, chez l'un comme chez l'autre.
  router = mac: {
    networking.interfaces.eth1.macAddress = mac;
    services.dnsmasq.settings = {
      interface = [ "eth1" ];
      dhcp-range = [ "192.168.1.20,192.168.1.20,1h" ];
      dhcp-option = [
        "option:router,${addresses.box}"
        "option:dns-server,${addresses.box}"
      ];
    };
  };
in
{
  name = "loquet-full-tunnel-away";

  nodes = {
    inherit (internet.nodes) maison web;

    box.imports = [
      internet.nodes.box
      (router homeMac)
    ];

    cafe = {
      imports = [
        internet.nodes.box
        (router "02:00:00:00:00:02")
      ];
      virtualisation.vlans = lib.mkForce [
        3
        2
      ];
      networking.interfaces.eth2 = lib.mkForce (internet.static "203.0.113.2" "2001:db8:ff::2");
    };

    pc = {
      imports = [ internet.nodes.pc ];
      virtualisation.vlans = lib.mkForce [
        1
        3
      ];
      networking = {
        defaultGateway = lib.mkForce null;
        defaultGateway6 = lib.mkForce null;
        nameservers = lib.mkForce [ ];
        interfaces = lib.genAttrs [ "eth1" "eth2" ] (_: {
          useDHCP = true;
          ipv4.addresses = lib.mkOverride 40 [ ];
          ipv6.addresses = lib.mkOverride 40 [ ];
        });
        dhcpcd.extraConfig = "noipv6";
      };
      # Loquet avant `startAwayFrom` : il écoutait moins de messages du noyau.
      specialisation.avant.configuration = {
        systemd.sockets.loquet-network.socketConfig.ListenNetlink = lib.mkForce "route 1360";
        services.loquet.links.wg-maison = {
          startAwayFrom = lib.mkForce null;
          autoStart = lib.mkForce false;
        };
      };
      services.loquet = {
        links.wg-maison = {
          addresses = [ "10.90.0.2" ];
          privateKeyFile = "/etc/wireguard.key";
          server = {
            publicKey = keys.maison.public;
            endpoint = "${addresses.maison}:${toString internet.port}";
          };
          fullTunnel.allow = true;
          startAwayFrom = {
            gateway = addresses.box;
            mac = lib.toUpper homeMac;
          };
        };
        groups.famille = {
          link = "wg-maison";
          members.maison.devices.serveur.addresses = [ "10.90.0.1" ];
        };
      };
    };
  };

  testScript = internet.helpers + ''
    CAFE = "203.0.113.2"
    UNIT = "loquet-link-wg-maison.service"

    def link_is(running, place, timeout=40):
        check = pc.wait_until_succeeds if running else pc.wait_until_fails
        check(f"systemctl is-active {UNIT}", timeout=timeout)
        expected = json.dumps({"link": "wg-maison", "place": place, "running": running}, separators=(",", ":"))
        pc.wait_until_succeeds(loquet("status --json") + f" | grep -F '{expected}'", timeout=timeout)

    def starts():
        return int(pc.succeed(f"journalctl -b -u {UNIT} | grep -c 'Finished Lien' || true"))

    def move(source, target):
        pc.succeed(f"ip link set {source} down", "sleep 2", f"ip link set {target} up")

    def exits_direct(address):
        pc.wait_until_succeeds(http(WEB) + f" | grep -x {address}", timeout=60)

    for machine in [box, cafe, maison, web]:
        machine.start()
    for machine in [box, cafe, maison, web]:
        machine.wait_for_unit("multi-user.target")
    # Le PC démarre à la maison : le café ne doit pas lui répondre le premier.
    cafe.succeed("ip link set eth1 down")
    pc.start()
    pc.wait_for_unit("multi-user.target")
    pc.succeed("ip link set eth2 down")
    cafe.succeed("ip link set eth1 up")

    with subtest("à la maison, le lien reste arrêté"):
        exits_direct(DIRECT)
        t.assertIn("${homeMac}", pc.succeed("ip neigh show ${addresses.box} dev eth1"))
        link_is(False, "home")
        t.assertIn("wg-maison: arrêté, sur le réseau connu", run("status"))
        t.assertEqual(starts(), 0)

    with subtest("au café, il démarre, même si la box a la même adresse"):
        move("eth1", "eth2")
        link_is(True, "away")
        exits_direct(CAFE)
        pc.wait_until_succeeds(http("10.90.0.1"), timeout=30)
        t.assertIn("wg-maison: en marche, ailleurs", run("status"))

    with subtest("les autres changements de réseau ne le relancent pas"):
        count = starts()
        for _ in range(3):
            pc.succeed("ip address add 198.51.100.1/32 dev lo", "sleep 3", "ip address del 198.51.100.1/32 dev lo", "sleep 3")
        t.assertEqual(starts(), count)
        link_is(True, "away")

    with subtest("sans réseau, rien ne change"):
        pc.succeed("ip link set eth2 down", "sleep 10")
        link_is(True, None)
        t.assertIn("pas encore reconnu", run("status"))
        t.assertEqual(starts(), count)
        pc.succeed("ip link set eth2 up")
        link_is(True, "away")
        t.assertEqual(starts(), count)

    with subtest("de retour à la maison, il s'arrête"):
        move("eth2", "eth1")
        link_is(False, "home")
        exits_direct(DIRECT)
        pc.fail(http("10.90.0.1"))

    with subtest("une carte muette n'empêche pas de reconnaître la maison sur une autre"):
        move("eth1", "eth2")
        link_is(True, "away")
        pc.succeed(
            "ip link add muette type veth peer name bout",
            "ip link set muette up",
            "ip link set bout up",
            "ip route add default via ${addresses.box} dev muette onlink metric 5",
        )
        move("eth2", "eth1")
        link_is(False, "home")
        # Seule, elle ne dit rien, et n'est pas questionnée sans fin.
        pc.succeed("ip link set eth1 down", "sleep 15")
        count_runs = "journalctl -b -u loquet-network.service | grep -c 'Finished\\|Failed to start' || true"
        runs = int(pc.succeed(count_runs))
        pc.succeed("sleep 30")
        t.assertEqual(int(pc.succeed(count_runs)), runs)
        link_is(False, None)
        pc.succeed("ip link delete muette", "ip link set eth1 up")
        link_is(False, "home")

    with subtest("une autre passerelle n'est pas la maison"):
        pc.succeed("ip route del default", "ip route add default via 192.168.1.99 dev eth1")
        pc.wait_until_succeeds(f"systemctl is-active {UNIT}", timeout=40)
        pc.succeed("ip route del default via 192.168.1.99 dev eth1", "systemctl restart dhcpcd.service")
        link_is(False, "home", timeout=60)

    with subtest("il ne s'arrête jamais pendant qu'il porte tout Internet"):
        t.assertIn("actif", run("vpn on wg-maison"))
        exits_by(MAISON)
        pc.succeed("systemctl start loquet-network.service")
        move("eth1", "eth2")
        exits_by(MAISON, timeout=60)
        link_is(True, "away")
        move("eth2", "eth1")
        exits_by(MAISON, timeout=60)
        link_is(True, "home")
        run("vpn off")
        link_is(False, "home")
        exits_direct(DIRECT)

    with subtest("éteint ailleurs, le tunnel laisse le lien en marche"):
        run("vpn on wg-maison")
        move("eth1", "eth2")
        exits_by(MAISON, timeout=60)
        run("vpn off")
        link_is(True, "away")
        exits_direct(CAFE)
        pc.succeed("sleep 5")
        link_is(True, "away")

    with subtest("il revient avec le pare-feu"):
        pc.succeed("systemctl stop nftables.service")
        pc.wait_until_fails(f"systemctl is-active {UNIT}", timeout=10)
        pc.succeed("ip address add 198.51.100.1/32 dev lo", "sleep 5", "ip address del 198.51.100.1/32 dev lo")
        pc.fail("systemctl is-active nftables.service")
        pc.succeed("systemctl start nftables.service")
        link_is(True, "away")

    with subtest("au réveil, le réseau est reconnu à nouveau, sans autre signe"):
        t.assertIn("loquet-resume.service", pc.succeed("systemctl list-dependencies --plain suspend.target"))
        # Le café devient la maison, sans que ce PC ne le voie.
        cafe.succeed("ip link set eth1 address ${homeMac}")
        pc.succeed("sleep 60")
        link_is(True, "away")
        pc.succeed("systemctl start loquet-resume.service")
        link_is(False, "home")
        cafe.succeed("ip link set eth1 address 02:00:00:00:00:02")

    with subtest("au démarrage aussi, loin du réseau connu, le lien démarre"):
        # dhcpcd remet lui-même les deux cartes en marche.
        box.succeed("ip link set eth1 down")
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        link_is(True, "away", timeout=60)
        exits_direct(CAFE)

    with subtest("après une mise à jour, le réseau est reconnu et suivi sans redémarrer"):
        base = pc.succeed("readlink -f /run/current-system").strip()
        # Plusieurs fois : systemd relance le socket pendant que Loquet le relance aussi.
        for _ in range(5):
            pc.succeed(f"{base}/specialisation/avant/bin/switch-to-configuration test >&2")
            pc.succeed(f"{base}/bin/switch-to-configuration test >&2")
        pc.succeed(f"{base}/specialisation/avant/bin/switch-to-configuration test >&2", f"systemctl stop {UNIT}")
        pc.succeed(f"{base}/bin/switch-to-configuration test >&2")
        link_is(True, "away")
        box.succeed("ip link set eth1 up")
        move("eth2", "eth1")
        link_is(False, "home")
  '';
}
