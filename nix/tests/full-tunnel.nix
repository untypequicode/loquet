# Le tunnel complet sur des liens de NixOS, avec systemd-resolved et Docker, vérifié avec du
# vrai trafic. La box regarde ce qui passe à côté pendant que tout change.
#
#   wg-maison  lien d'un groupe permanent, tunnel complet, avec l'IPv6
#   wg-bureau  lien de Mes PC, tunnel complet, sans IPv6, arrêté d'habitude
#   wg-pair    lien de Mes PC qui passe dans wg-maison, par l'adresse d'un membre
#   wg-attend  lien de Mes PC où ce PC attend l'autre bout
{ lib, loquetModule }:

let
  internet = import ./internet.nix { inherit lib loquetModule; };
  inherit (internet) addresses keys;
  tailscale = import ./headscale.nix { serverAddress = addresses.web; };

  # Une machine de la maison, que ce PC ne joint que par wg-maison.
  tower = "192.168.50.35";
  pairPort = 51871;
  listenPort = 51999;

  link = settings: { privateKeyFile = "/etc/wireguard.key"; } // settings;
in
{
  name = "loquet-full-tunnel";

  nodes = internet.nodes // {
    maison = {
      imports = [ internet.nodes.maison ];
      networking = {
        interfaces.lo.ipv4.addresses = [
          {
            address = tower;
            prefixLength = 32;
          }
        ];
        wireguard.interfaces.wg1 = {
          listenPort = pairPort;
          privateKey = keys.pair.private;
          ips = [ "10.77.0.1/24" ];
          mtu = 1280;
          peers = [
            {
              publicKey = keys.pc.public;
              allowedIPs = [ "10.77.0.2/32" ];
            }
          ];
        };
      };
    };

    box = {
      imports = [ internet.nodes.box ];
      networking = {
        # Elle se présente à ce PC avec son adresse sur Internet.
        interfaces.eth1.ipv4.routes = [
          {
            address = addresses.pc;
            prefixLength = 32;
            options.src = addresses.boxOutside;
          }
        ];
        wireguard.interfaces.wg0 = {
          listenPort = internet.port;
          privateKey = keys.box.private;
          ips = [ "10.78.0.1/24" ];
          peers = [
            {
              publicKey = keys.pc.public;
              endpoint = "${addresses.pc}:${toString listenPort}";
              allowedIPs = [ "10.78.0.2/32" ];
              persistentKeepalive = 5;
            }
          ];
        };
      };
    };

    pc = {
      imports = [
        internet.nodes.pc
        tailscale.webImage
      ];
      services.resolved.enable = true;
      # Sans compte, il essaie quand même de joindre Internet, et marque son trafic.
      services.tailscale.enable = true;
      networking.firewall.allowedUDPPorts = [ listenPort ];
      services.loquet = {
        links = {
          wg-maison = link {
            addresses = [
              "10.90.0.2"
              "fd90::2"
            ];
            server = {
              publicKey = keys.maison.public;
              endpoint = "${addresses.maison}:${toString internet.port}";
            };
            fullTunnel = {
              allow = true;
              dns = [ "10.90.0.1" ];
            };
          };
          wg-bureau = link {
            addresses = [ "10.91.0.2" ];
            autoStart = false;
            server = {
              publicKey = keys.bureau.public;
              endpoint = "${addresses.bureau}:${toString internet.port}";
            };
            fullTunnel = {
              allow = true;
              dns = [ "10.91.0.1" ];
            };
          };
          wg-pair = link {
            addresses = [ "10.77.0.2" ];
            mtu = 1280;
            server = {
              publicKey = keys.pair.public;
              endpoint = "${tower}:${toString pairPort}";
            };
          };
          wg-attend = link {
            addresses = [ "10.78.0.2" ];
            inherit listenPort;
            server.publicKey = keys.box.public;
          };
        };
        ownDevices = {
          tour = {
            link = "wg-pair";
            addresses = [ "10.77.0.1" ];
          };
          grenier = {
            link = "wg-attend";
            addresses = [ "10.78.0.1" ];
          };
        };
        groups.famille = {
          link = "wg-maison";
          members.maison.devices = {
            serveur.addresses = [ "10.90.0.1" ];
            tour-maison.addresses = [ tower ];
          };
          incoming.tcp = [ 3600 ];
        };
      };
    };
  };

  testScript = internet.helpers + ''
    PAIR, WAITS = "10.77.0.1", "10.78.0.1"
    CONTAINER = f"docker exec web wget -T 2 -qO- http://{WEB}/"
    CONTAINER6 = f"docker exec web wget -T 2 -qO- http://{WEB6}/"
    INSIDE = [
        f"docker exec web wget -T 1 -qO- http://{WEB}/",
        f"docker exec web wget -T 1 -qO- http://{WEB6}/",
        f"docker exec web nslookup qui.test {BOX}",
        f"docker exec web ping -c1 -W1 {WEB}",
    ]

    def connections_go_on(timeout=40):
        for name in ["member", "pair", "waits"]:
            grows(pc, name, timeout)
        grows(maison, "member", timeout)
        grows(maison, "pair", timeout)
        grows(box, "waits", timeout)

    def nothing_enters():
        """Le tunnel n'ouvre rien : ni ce PC, ni ses conteneurs."""
        for port in [80, 3500, 8080, 8090]:
            maison.fail(http("10.90.0.2", port))
            maison.fail(http("[fd90::2]", port))
            # Une adresse d'Internet, à travers le tunnel.
            maison.fail(http("10.90.0.2", port, "--interface 198.51.100.7"))
        maison.fail("ping -c1 -W2 -I 198.51.100.7 10.90.0.2")
        maison.fail(http("172.17.0.2", 80))

    def network():
        shown = pc.succeed("ip rule; ip -6 rule; ip route; ip -6 route | grep -v fe80")
        # L'ordre des routes ne compte pas, ni ce que le test a remis lui-même.
        return sorted(line.replace(" proto static", "").strip() for line in shown.splitlines())

    def dns():
        shown = pc.succeed("resolvectl dns eth1; resolvectl domain; resolvectl query qui.test | grep link")
        # Un lien relancé par le test a un autre numéro.
        return sorted(line.split("(", 1)[-1] for line in shown.splitlines())

    def network_is_as_before():
        t.assertEqual(network(), before)
        t.assertEqual(pc.succeed("ip route show table 27761 2>/dev/null || true").strip(), "")
        t.assertEqual(dns(), dns_before)
        t.assertNotIn("0x6c71", pc.succeed("wg show all fwmark"))
        pc.fail("nft list chain inet loquet tunnel_block_out | grep reject")
        pc.fail("systemctl is-active loquet-full-tunnel.service")

    start_all()
    for machine in [box, maison, bureau, web, pc]:
        machine.wait_for_unit("multi-user.target")
    maison.succeed(
        "ip address add 198.51.100.7/32 dev lo",
        "ip route add 172.17.0.0/16 dev wg0",
    )
    pc.succeed("docker load < /etc/web.tar.gz")
    pc.succeed(
        "docker network create --ipv6 --subnet 172.31.0.0/24 --subnet fd91::/64 reseau",
        "docker run -d --init --restart always --network reseau --name web -p 8090:80 web:test",
    )

    with subtest("en direct, tout sort par la box, et la recherche le voit"):
        exits_by(DIRECT, DIRECT6, timeout=60)
        dns_answers("box", timeout=60)
        pc.wait_until_succeeds(CONTAINER, timeout=60)
        pc.wait_until_succeeds(CONTAINER6, timeout=30)
        leaks_are_seen()

    pc.wait_until_succeeds(http("10.90.0.1"), timeout=60)
    for address, name in [("10.90.0.1", "member"), (PAIR, "pair"), (WAITS, "waits")]:
        pc.wait_until_succeeds(http(address), timeout=60)
        start_drip(pc, address, name)
    start_drip(maison, "10.90.0.2", "member")
    start_drip(maison, "10.77.0.2", "pair")
    start_drip(box, "10.78.0.2", "waits")
    before = network()
    dns_before = dns()

    with subtest("les liens qui peuvent servir de tunnel, et les refus"):
        shown = run("vpn list")
        t.assertEqual(shown, run("vpn"))
        t.assertIn(f"wg-maison ({MAISON}:51820): éteint", shown)
        t.assertIn("wg-bureau", shown)
        t.assertNotIn("wg-pair", shown)
        listed = json.loads(run("vpn --json"))
        t.assertEqual([link["full_tunnel"]["state"] for link in listed], ["off", "off"])
        refused("vpn on wg-pair", "fullTunnel.allow")
        refused("vpn on absent", "Aucun lien « absent »")
        refused("vpn off", "Aucun tunnel complet")
        t.assertIsNone(tunnel())

    with subtest("tout Internet passe par le tunnel, DNS et IPv6 compris, sans rien couper"):
        with NoLeak("on", INSIDE) as leak:
            # Ce qui sort avant que la commande ne finisse n'est pas une fuite.
            output = run("vpn on wg-maison")
            box.succeed(": > /tmp/leaks")
            t.assertIn("actif", output)
            t.assertIn("DNS : 10.90.0.1", output)
            exits_by(MAISON, MAISON6)
            dns_answers("maison")
            t.assertEqual(pc.succeed(CONTAINER), MAISON)
            t.assertEqual(pc.succeed(CONTAINER6), MAISON6)
            connections_go_on()
        shown = status()
        t.assertEqual(shown["full_tunnel"]["state"], "active")
        t.assertEqual(shown["full_tunnel_links"], ["wg-bureau", "wg-maison"])
        t.assertIn("Tunnel complet (wg-maison)\n  actif", run("status"))
        t.assertIn("wg-maison (203.0.113.10:51820): actif", run("vpn"))

    with subtest("le réseau local reste joignable, sauf son DNS"):
        pc.succeed(http(BOX))
        pc.fail(f"dig +tries=1 +time=2 @{BOX} qui.test | grep -w {ANSWERS['box']}")
        pc.succeed(f"dig +tries=1 +time=2 qui.test | grep -w {ANSWERS['maison']}")
        # Et il joint encore ce qu'un conteneur lui publie.
        box.succeed(http("192.168.1.20", 8090, f"--interface {BOX}"))

    with subtest("rien n'entre par le tunnel sans une autorisation"):
        nothing_enters()
        # La seule du groupe.
        maison.succeed(receives("10.90.0.2"))

    with subtest("les groupes décident encore des adresses des membres"):
        pc.succeed(http("10.90.0.1"))
        run("close famille")
        pc.fail(http("10.90.0.1"), http("${tower}"))
        # Le DNS du tunnel est chez ce membre, et marche encore. Mes PC aussi, à travers lui.
        dns_answers("maison")
        exits_by(MAISON, MAISON6)
        grows(pc, "pair")
        run("open famille")
        pc.succeed(http("10.90.0.1"))
        connections_go_on()

    with subtest("passer à un autre tunnel ne laisse rien sortir en direct"):
        with NoLeak("switch", INSIDE):
            for _ in range(2):
                output = run("vpn on wg-bureau")
                t.assertIn("IPv6 : bloquée", output)
                exits_by(BUREAU)
                dns_answers("bureau")
                t.assertEqual(pc.succeed(CONTAINER), BUREAU)
                pc.fail(CONTAINER6)
                connections_go_on()
                run("vpn on wg-maison")
                exits_by(MAISON, MAISON6)
                dns_answers("maison")
                # Il était arrêté avant.
                pc.wait_until_fails("ip link show wg-bureau", timeout=10)
                connections_go_on()

    with subtest("ce qu'un autre programme retire revient, et le reste ne réveille pas loquetd"):
        with NoLeak("rules", INSIDE):
            for family in ["-4", "-6"]:
                pc.succeed(f"ip {family} rule del priority 5205", f"ip {family} route flush table 27761")
                pc.wait_until_succeeds(f"ip {family} rule | grep ^5205", timeout=20)
            exits_by(MAISON, MAISON6)
        pc.succeed("sleep 5; systemctl stop loquetd.service")
        pc.succeed("ip rule add priority 9999 lookup main", "sleep 5", "ip rule del priority 9999", "sleep 5")
        pc.fail("systemctl is-active loquetd.service")

    with subtest("la coupure d'urgence coupe les membres, pas le tunnel"):
        run("lockdown")
        pc.fail(http("10.90.0.1"))
        maison.fail(receives("10.90.0.2"))
        exits_by(MAISON, MAISON6)
        dns_answers("maison")
        grows(pc, "pair")
        t.assertIn("La coupure d'urgence n'y touche pas", run("status"))
        run("vpn off", "vpn on wg-maison")
        exits_by(MAISON, MAISON6)
        run("lockdown --lift", user="root")
        pc.succeed(http("10.90.0.1"))

    with subtest("le tunnel tient sans loquetd, et quand le pare-feu est rechargé ou relancé"):
        with NoLeak("firewall", INSIDE):
            pc.succeed("systemctl stop loquetd.service")
            exits_by(MAISON, MAISON6)
            pc.succeed("systemctl stop loquetd.socket loquetd.service", "systemctl reload nftables.service")
            exits_by(MAISON, MAISON6)
            dns_answers("maison")
            pc.succeed("systemctl start loquetd.socket")
            pc.succeed("systemctl restart nftables.service")
            exits_by(MAISON, MAISON6, timeout=40)
            dns_answers("maison")
            pc.succeed(CONTAINER)
            # Arrêté pour de bon : le lien tombe, et rien ne passe à côté.
            pc.succeed("systemctl stop nftables.service")
            is_blocked()
            pc.succeed("sleep 5")
            is_blocked()
            pc.fail("systemctl is-active nftables.service")
            pc.succeed("systemctl start nftables.service")
            exits_by(MAISON, MAISON6, timeout=40)
            dns_answers("maison")
        connections_go_on()

    with subtest("le tunnel perdu bloque Internet, même sans loquetd, et status le dit"):
        with NoLeak("death", INSIDE):
            # Rien ne le relance : même plus loquetd.
            pc.succeed(
                "systemctl stop loquet-network.socket loquet-full-tunnel.service loquetd.socket loquetd.service",
                "ip link delete wg-maison",
            )
            is_blocked()
            pc.fail(CONTAINER)
            pc.fail("getent ahostsv4 autre.test")
            pc.succeed("systemctl reload nftables.service")
            is_blocked()
            pc.succeed(http(BOX))
            pc.succeed("systemctl start loquetd.socket loquet-network.socket")
            exits_by(MAISON, MAISON6, timeout=40)
            dns_answers("maison")
            tunnel_is("wg-maison", "active")
            # Seul le serveur ne répond plus.
            maison.succeed(
                "nft add table inet panne",
                "nft 'add chain inet panne input { type filter hook input priority 0; }'",
                "nft 'add chain inet panne output { type filter hook output priority 0; }'",
                "nft add rule inet panne input udp dport ${toString internet.port} drop",
                "nft add rule inet panne output udp sport ${toString internet.port} drop",
            )
            tunnel_is("wg-maison", "blocked", timeout=90)
            is_blocked()
            t.assertIn("tombé : Internet est bloqué", run("status"))
            maison.succeed("nft delete table inet panne")
            tunnel_is("wg-maison", "active", timeout=60)
            exits_by(MAISON, MAISON6)
        connections_go_on(timeout=60)

    with subtest("changer de réseau ne laisse rien passer"):
        with NoLeak("network", INSIDE):
            pc.succeed(
                "ip link set eth1 down",
                "sleep 3",
                "ip link set eth1 up",
                "ip address replace ${addresses.pc6}/64 dev eth1 nodad",
                "ip route replace default via ${addresses.box}",
                "ip -6 route replace default via ${addresses.box6} dev eth1",
            )
            exits_by(MAISON, MAISON6, timeout=60)
            dns_answers("maison")

    with subtest("éteindre rend tout comme avant, sans rien couper"):
        run("vpn off")
        network_is_as_before()
        exits_by(DIRECT, DIRECT6)
        dns_answers("box")
        pc.succeed(CONTAINER)
        pc.wait_until_succeeds(CONTAINER6, timeout=20)
        connections_go_on()
        t.assertIsNone(tunnel())
        # Une connexion du tunnel ne continue pas en clair.
        run("vpn on wg-bureau")
        exits_by(BUREAU)
        run("vpn off")
        pc.wait_until_fails("ip link show wg-bureau", timeout=10)
        network_is_as_before()

    with subtest("il ne revient pas après un redémarrage"):
        run("vpn on wg-maison")
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        exits_by(DIRECT, DIRECT6, timeout=60)
        dns_answers("box")
        t.assertIsNone(tunnel())
  '';
}
