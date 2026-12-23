# Un groupe permanent dont seule alice est membre, vérifié avec du vrai trafic.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) neighborAddress serverAddress wireguard;
  inherit (wireguard) addresses addresses6 keys;

  internetAddress = "203.0.113.1";
  keyFile = "/var/lib/wg-friends.key";

  # Répond avec l'adresse du client, en TCP (HTTP) et en UDP.
  echo =
    { pkgs, ... }:
    let
      program = pkgs.writeText "echo.py" ''
        import socket, socketserver, threading

        class Tcp(socketserver.StreamRequestHandler):
            def handle(self):
                self.rfile.readline()
                body = self.client_address[0].removeprefix("::ffff:")
                self.wfile.write(f"HTTP/1.0 200 OK\r\n\r\n{body}".encode())

        class Drip(socketserver.StreamRequestHandler):
            def handle(self):
                while not threading.Event().wait(0.2):
                    self.wfile.write(b"x")

        class Udp(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                sock.sendto(data, self.client_address)

        class TcpServer(socketserver.ThreadingTCPServer):
            address_family = socket.AF_INET6
            allow_reuse_address = True

        # Sans fils : socat finit par un paquet vide, à renvoyer en dernier.
        class UdpServer(socketserver.UDPServer):
            address_family = socket.AF_INET6

        servers = [TcpServer(("::", port), Tcp) for port in (80, 3500, 8080)]
        servers += [TcpServer(("::", 3600), Drip)]
        servers += [UdpServer(("::", port), Udp) for port in (5000, 5001)]
        for server in servers:
            threading.Thread(target=server.serve_forever).start()
      '';
    in
    {
      environment.systemPackages = [
        pkgs.curl
        pkgs.socat
      ];
      # Écoute avant le pare-feu et le réseau, pour voir tout accès trop précoce.
      systemd.services.echo = {
        wantedBy = [ "multi-user.target" ];
        before = [ "nftables.service" ];
        unitConfig.DefaultDependencies = false;
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${program}";
      };
    };

  member = node: {
    imports = [
      node
      echo
    ];
    networking.firewall.trustedInterfaces = [ "wg0" ];
  };
in
{
  name = "loquet-permanent-group";

  nodes = network.nodes // {
    alice = member network.nodes.alice;
    bob = member network.nodes.bob;

    server = {
      imports = [
        network.nodes.server
        echo
      ];
      networking = {
        firewall.allowedTCPPorts = [ 80 ];
        interfaces.lo.ipv4.addresses = [
          {
            address = internetAddress;
            prefixLength = 32;
          }
        ];
      };
    };

    pc = { pkgs, ... }: {
      imports = [
        network.nodes.pc
        echo
      ];
      environment.systemPackages = [ pkgs.conntrack-tools ];
      # Ce PC transmet les paquets : c'est à Loquet de bloquer le réseau local.
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
      networking = {
        defaultGateway = serverAddress;
        nameservers = [ serverAddress ];
      };

      services.loquet = {
        links.wg-friends = {
          addresses = [
            addresses.pc
            addresses6.pc
          ];
          privateKeyFile = keyFile;
          server = {
            publicKey = keys.server.public;
            inherit (wireguard) endpoint;
          };
        };
        groups.friends = {
          link = "wg-friends";
          members.alice.devices.laptop.addresses = [
            addresses.alice
            addresses6.alice
          ];
          incoming = {
            tcp = [
              80
              3500
              {
                from = 3000;
                to = 3999;
              }
            ];
            udp = [ 5000 ];
          };
        };
      };

      specialisation = {
        fewer-incoming.configuration.services.loquet.groups.friends.incoming.tcp = lib.mkForce [ 80 ];
        restricted-outgoing.configuration.services.loquet.groups.friends.outgoing.tcp = [ 80 ];
      };
    };
  };

  testScript = ''
    import json

    PC, PC6 = "${addresses.pc}", "[${addresses6.pc}]"
    ALICE, ALICE6 = "${addresses.alice}", "[${addresses6.alice}]"
    BOB, BOB6 = "${addresses.bob}", "[${addresses6.bob}]"
    KEY = "${keys.pc.private}"
    SWITCH = "/run/booted-system/specialisation/{}/bin/switch-to-configuration test"

    def http(host, port=80):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def udp(host, port):
        return f"echo hello | socat -t2 - UDP:{host}:{port} | grep hello"

    def loquet(args, lang="fr_FR"):
        return f"su owner -c 'LANG={lang}.UTF-8 loquet {args} 2>&1'"

    def drip_moves(seconds=3):
        size = "stat -c %s /tmp/drip"
        before = alice.succeed(size)
        alice.succeed(f"sleep {seconds}")
        return alice.succeed(size) != before

    def probe_during(action):
        """Ce qu'alice a pu joindre, à tout instant, pendant l'action."""
        alice.succeed("rm -f /tmp/reached; touch /tmp/reached /tmp/probing")
        alice.execute(
            "while test -e /tmp/probing; do for port in 80 8080; do"
            f" (curl -sf -m 2 http://{PC}:$port/ && echo $port >> /tmp/reached) & done;"
            " sleep 0.1; done >/dev/null 2>&1 &"
        )
        action()
        alice.succeed("rm /tmp/probing; sleep 3")
        return set(alice.succeed("cat /tmp/reached").split())

    def filter_holds():
        alice.succeed(http(PC))
        alice.fail(http(PC, 8080))
        bob.fail(http(PC))

    start_all()
    for machine in [server, alice, bob, neighbor, pc]:
        machine.wait_for_unit("multi-user.target")

    with subtest("le lien attend sa clé, puis monte seul"):
        pc.succeed(f"(umask 077; echo '{KEY}' > ${keyFile})")
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("un membre joint les ports autorisés, et eux seuls"):
        for port in [80, 8080]:
            pc.succeed(http("localhost", port))
        for host in [PC, PC6]:
            alice.succeed(http(host), http(host, 3500))
            alice.succeed(udp(host, 5000))
            alice.fail(http(host, 8080))
            alice.fail(udp(host, 5001))

    with subtest("le sortant est permis par défaut"):
        for host in [ALICE, ALICE6]:
            pc.succeed(http(host), http(host, 8080), udp(host, 5001))

    with subtest("le ping est permis dans les deux sens"):
        pc.succeed(f"ping -c1 -W2 {ALICE}", "ping -c1 -W2 ${addresses6.alice}")
        alice.succeed(f"ping -c1 -W2 {PC}", "ping -c1 -W2 ${addresses6.pc}")

    with subtest("une adresse du lien sans membre est bloquée"):
        def bob_is_blocked():
            for host in [PC, PC6]:
                bob.fail(http(host))
            for host in [BOB, BOB6]:
                pc.fail(http(host))
            bob.fail(f"ping -c1 -W2 {PC}")
            bob.fail("ping -c1 -W2 ${addresses6.pc}")
        alice.succeed(http(BOB), http(BOB6))
        bob_is_blocked()
        # Même si WireGuard et les routes laissaient passer son adresse.
        pc.succeed(
            "wg set wg-friends peer '${keys.server.public}' allowed-ips 10.90.0.0/24,fd90::/64",
            "ip route add ${addresses.bob} dev wg-friends",
            "ip route add ${addresses6.bob} dev wg-friends",
        )
        bob_is_blocked()
        pc.succeed("systemctl restart loquet-link-wg-friends")
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("un membre ne joint pas le réseau local par ce PC"):
        pc.succeed("ping -c1 -W2 ${neighborAddress}")
        t.assertEqual(pc.succeed("cat /proc/sys/net/ipv4/ip_forward").strip(), "1")
        alice.fail("ping -c1 -W2 ${neighborAddress}")
        # Ni ce PC par son adresse du réseau local.
        alice.fail(http("192.168.2.20"))
        neighbor.fail(f"ping -c1 -W2 {ALICE}")

    with subtest("Internet reste hors du lien et le DNS est inchangé"):
        t.assertEqual(pc.succeed(http("${internetAddress}")), "192.168.1.20")
        t.assertEqual(pc.succeed(http(ALICE)), PC)
        dns = pc.succeed("cat /etc/resolv.conf")
        t.assertIn("nameserver ${serverAddress}", dns)
        pc.succeed("systemctl stop loquet-link-wg-friends")
        t.assertEqual(pc.succeed("cat /etc/resolv.conf"), dns)
        pc.succeed("systemctl start loquet-link-wg-friends")
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("status affiche le groupe, ses membres et ses autorisations"):
        t.assertEqual(
            pc.succeed(loquet("status")),
            "friends (permanent)\n"
            "  Membres\n"
            "    alice: laptop (${addresses.alice}, ${addresses6.alice})\n"
            "  Entrant\n"
            "    TCP 80, 3500, 3000-3999\n"
            "    UDP 5000\n"
            "  Sortant\n"
            "    tout\n",
        )
        t.assertIn("  Outgoing\n    everything\n", pc.succeed(loquet("status", lang="en_US")))
        t.assertEqual(
            json.loads(pc.succeed(loquet("status --json"))),
            {"groups": [{
                "name": "friends",
                "permanent": True,
                "members": [{
                    "name": "alice",
                    "devices": [
                        {"name": "laptop", "addresses": ["${addresses.alice}", "${addresses6.alice}"]}
                    ],
                }],
                "incoming": {"only": {
                    "tcp": [
                        {"from": 80, "to": 80},
                        {"from": 3500, "to": 3500},
                        {"from": 3000, "to": 3999},
                    ],
                    "udp": [{"from": 5000, "to": 5000}],
                }},
                "outgoing": "all",
            }]},
        )

    with subtest("le filtrage ne dépend pas de loquetd"):
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        filter_holds()
        pc.succeed("systemctl start loquetd.socket")

    with subtest("recharger ou relancer le pare-feu n'ouvre rien"):
        def reload():
            for _ in range(10):
                pc.succeed("systemctl reload nftables", "sleep 0.3")
        t.assertEqual(probe_during(reload), {"80"})
        def restart():
            pc.succeed("systemctl restart nftables")
            alice.wait_until_succeeds(http(PC), timeout=60)
        t.assertEqual(probe_during(restart), {"80"})
        filter_holds()

    with subtest("sans filtrage, pas de lien"):
        pc.succeed("systemctl stop nftables")
        pc.fail("ip link show wg-friends")
        alice.fail(http(PC))
        # Le filtrage chargé ne connaît pas ce lien.
        pc.succeed(
            "systemctl start nftables",
            "systemctl stop loquet-link-wg-friends",
            "nft delete element inet loquet links '{ \"wg-friends\" }'",
        )
        pc.fail("systemctl start loquet-link-wg-friends")
        pc.fail("ip link show wg-friends")
        pc.succeed("systemctl reload nftables")
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("au démarrage, rien d'autre que les ports autorisés n'est joignable"):
        def boot():
            pc.shutdown()
            pc.start()
            pc.wait_for_unit("multi-user.target")
            alice.wait_until_succeeds(http(PC), timeout=60)
        t.assertEqual(probe_during(boot), {"80"})
        filter_holds()

    with subtest("retirer une autorisation coupe la connexion en cours, pour de bon"):
        alice.execute(f"socat -u TCP:{PC}:3600 CREATE:/tmp/drip >/dev/null 2>&1 &")
        alice.wait_until_succeeds("test -s /tmp/drip", timeout=30)
        t.assertTrue(drip_moves())
        pc.succeed(SWITCH.format("fewer-incoming"))
        t.assertFalse(drip_moves())
        # Le noyau oublie la connexion : elle ne doit pas renaître comme sortante.
        pc.succeed("conntrack -D -p tcp --dport 3600")
        # Assez long pour que ce PC renvoie ses données en attente.
        t.assertFalse(drip_moves(seconds=30))
        alice.succeed(http(PC))
        alice.fail(http(PC, 3500))

    with subtest("le sortant peut être restreint"):
        pc.succeed(http(ALICE, 8080))
        pc.succeed(SWITCH.format("restricted-outgoing"))
        pc.succeed(http(ALICE), http(ALICE6))
        pc.fail(http(ALICE, 8080))
        pc.fail(udp(ALICE, 5000))
        pc.succeed(f"ping -c1 -W2 {ALICE}")
        output = pc.succeed(loquet("status"))
        t.assertIn("  Sortant\n    TCP 80\n", output)

    with subtest("une clé mal formée est refusée sans être affichée"):
        pc.succeed(f"echo '{KEY[:-3]}!A=' > ${keyFile}")
        pc.fail("systemctl restart loquet-link-wg-friends")
        t.assertIn("not a valid WireGuard key", pc.succeed("journalctl -u loquet-link-wg-friends"))
        pc.succeed(f"echo '{KEY}' > ${keyFile}")
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("la clé n'apparaît ni dans le Nix store, ni dans les journaux, ni dans status"):
        secret = KEY[:20]
        pc.succeed(f"grep -qF '{secret}' ${keyFile}")
        journal = pc.succeed("journalctl -o cat --no-pager")
        t.assertIn("loquet", journal)
        t.assertNotIn(secret, journal)
        for args in ["status", "status --json"]:
            t.assertNotIn(secret, pc.succeed(loquet(args)))
        # Tout ce qui est propre à cette configuration, sans relire les paquets.
        paths = pc.succeed(
            "nix-store -qR /run/current-system | grep -E 'loquet|unit|etc|nixos-system|nftables'"
        ).split()
        t.assertTrue(any("unit-loquet-link" in path for path in paths), paths)
        status, _ = pc.execute(f"grep -rqF '{secret}' {' '.join(paths)}")
        t.assertEqual(status, 1)
  '';
}
