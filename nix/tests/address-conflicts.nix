# Des membres dont l'adresse existe aussi sur le réseau local du PC, vérifié avec du
# vrai trafic : une machine y répond à la même adresse. `echo` rend l'adresse de son
# client, ce qui dit par où le PC est passé.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) neighborAddress serverAddress wireguard;
  inherit (wireguard) addresses addresses6 keys;

  gatewayAddress = "192.168.2.254";
  dnsAddress = "192.168.2.53";
  # Une adresse du réseau local qu'aucun membre n'utilise.
  printerAddress = "192.168.2.31";

  echo = import ./echo.nix;

  member = node: address: {
    imports = [
      node
      echo
    ];
    networking = {
      firewall.trustedInterfaces = [ "wg0" ];
      wireguard.interfaces.wg0.ips = [ "${address}/32" ];
    };
  };
in
{
  name = "loquet-address-conflicts";

  nodes = network.nodes // {
    # La même adresse que `neighbor`.
    alice =
      { pkgs, ... }:
      {
        imports = [ (member network.nodes.alice neighborAddress) ];
        environment.systemPackages = [ pkgs.tcpdump ];
      };
    bob = member network.nodes.bob gatewayAddress;

    neighbor = {
      imports = [
        network.nodes.neighbor
        echo
      ];
      networking.firewall.trustedInterfaces = [ "eth1" ];
    };

    pc = {
      imports = [
        network.nodes.pc
        echo
      ];
      networking = {
        defaultGateway = {
          address = gatewayAddress;
          interface = "eth2";
        };
        nameservers = [ dnsAddress ];
        firewall = {
          # Comme avec Tailscale : ce n'est pas à NixOS d'arrêter une adresse usurpée.
          checkReversePath = "loose";
          interfaces.eth2.allowedUDPPorts = [ 5000 ];
        };
      };

      services.loquet = {
        links.wg-friends = {
          addresses = [
            addresses.pc
            addresses6.pc
          ];
          # Une clé de test : un vrai secret n'irait pas dans le Nix store.
          privateKeyFile = "/etc/wg-friends.key";
          server = {
            publicKey = keys.server.public;
            inherit (wireguard) endpoint;
          };
        };
        groups.friends = {
          link = "wg-friends";
          members = {
            alice.devices.laptop.addresses = [
              addresses.alice
              neighborAddress
            ];
            bob.devices.laptop.addresses = [ gatewayAddress ];
          };
          incoming = {
            tcp = [ 80 ];
            udp = [ 5000 ];
          };
        };
      };
      environment.etc."wg-friends.key" = {
        text = keys.pc.private;
        mode = "0400";
      };
    };
  };

  testScript = ''
    import json

    PC, PC_LOCAL = "${addresses.pc}", "192.168.2.20"
    ALICE, SHARED = "${addresses.alice}", "${neighborAddress}"
    GATEWAY, PRINTER = "${gatewayAddress}", "${printerAddress}"

    def loquet(args, user="owner", lang="fr_FR"):
        return f"su {user} -c 'LANG={lang}.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="owner"):
        for args in commands:
            output = pc.succeed(loquet(args, user))
        return output

    def refused(args, explanation):
        status, output = pc.execute(loquet(args))
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)

    def http(host, port=80, source=None):
        interface = f"--interface {source}" if source else ""
        return f"curl -sf --noproxy '*' -m 3 {interface} http://{host}:{port}/"

    def udp(host, source):
        return f"echo hello | socat -t2 - UDP:{host}:5000,bind={source} | grep hello"

    def conflicts():
        found = json.loads(run("status --json")).get("conflicts", [])
        return {(conflict["member"], conflict["address"]): conflict["kind"] for conflict in found}

    def reached_by_link(address):
        """Le client que voit la machine jointe est ce PC, sur le lien."""
        return http(address) + f" | grep -x {PC}"

    def reached_locally(address):
        return http(address) + f" | grep -x {PC_LOCAL}"

    LOCAL = {"local_network": "eth2"}
    AT_BOOT = {("alice", SHARED): LOCAL, ("bob", GATEWAY): "gateway"}

    def boot_state_holds():
        alice.wait_until_succeeds(http(PC, source=SHARED), timeout=60)
        pc.succeed(reached_by_link(SHARED), reached_by_link(ALICE))
        pc.succeed(reached_locally(PRINTER), reached_locally(GATEWAY))
        bob.fail(http(PC, source=GATEWAY))

    start_all()
    for machine in [server, alice, bob, neighbor, pc]:
        machine.wait_for_unit("multi-user.target")
    # Le serveur mène aussi à ces adresses-là par les membres.
    server.succeed(
        f"wg set wg0 peer '${keys.alice.public}' allowed-ips {ALICE}/32,{SHARED}/32",
        f"wg set wg0 peer '${keys.bob.public}' allowed-ips ${addresses.bob}/32,{GATEWAY}/32",
    )
    for address in [PRINTER, GATEWAY]:
        neighbor.succeed(f"ip address add {address}/24 dev eth1")

    with subtest("le lien l'emporte pour l'adresse du membre, pas pour les autres"):
        boot_state_holds()

    with subtest("status signale les conflits"):
        t.assertEqual(conflicts(), AT_BOOT)
        output = run("status")
        t.assertIn(
            f"\n\nConflits d'adresses\n  alice: laptop ({SHARED})"
            " existe aussi sur le réseau local (eth2). ",
            output,
        )
        t.assertIn(f"\n  bob: laptop ({GATEWAY}) désactivée tant que le conflit dure : ", output)
        t.assertIn("the link wins", pc.succeed(loquet("status", lang="en_US")))

    with subtest("sans loquetd, un lien qui monte ne prend pas l'adresse de la box"):
        services = "loquet-network.socket loquet-network.service loquetd.socket loquetd.service"
        pc.succeed(
            f"systemctl stop {services}",
            "rm -r /run/loquetd",
            "systemctl restart loquet-link-wg-friends",
        )
        boot_state_holds()
        pc.succeed("systemctl start loquetd.socket loquet-network.socket")

    with subtest("une adresse dont ce PC a besoin est refusée"):
        run("group add jeux", "member add jeux carl", user="root")
        pc.succeed(
            "ip address add fd02::20/64 dev eth2 nodad",
            "ip route add default via fd02::1 dev eth2 metric 5000",
        )
        for address, reason in [
            (PC, "adresse de ce PC"),
            (PC_LOCAL, "adresse de ce PC"),
            ("192.168.1.20", "adresse de ce PC"),
            ("127.0.0.1", "adresse de ce PC"),
            ("192.168.2.255", "adresse de ce PC"),
            ("fd02::20", "adresse de ce PC"),
            ("fe80::1", "adresse de ce PC"),
            (GATEWAY, "adresse de la box"),
            ("fd02::1", "adresse de la box"),
            ("${serverAddress}", "serveur WireGuard"),
            ("${dnsAddress}", "serveur DNS"),
        ]:
            refused(f"device add carl tour {address}", f"Adresse refusée : {address}, ")
            refused(f"device add carl tour 192.0.2.9 {address}", reason)
        t.assertIn("carl: aucun appareil\n", run("status"))
        # Celle d'une autre machine du réseau local est acceptée, et signalée.
        run("device add carl tour 192.168.2.40")
        t.assertEqual(conflicts(), AT_BOOT | {("carl", "192.168.2.40"): LOCAL})
        run("group remove jeux")
        pc.succeed("ip address del fd02::20/64 dev eth2")

    with subtest("l'adresse d'un membre qui devient celle de la box est désactivée, puis remise"):
        pc.succeed(f"ip route replace default via {SHARED} dev eth2")
        pc.wait_until_succeeds(reached_locally(SHARED), timeout=30)
        alice.fail(http(PC, source=SHARED))
        alice.succeed(http(PC, source=ALICE))
        # L'ancienne box est redevenue une adresse comme une autre.
        pc.wait_until_succeeds(reached_by_link(GATEWAY), timeout=30)
        bob.succeed(http(PC, source=GATEWAY))
        t.assertEqual(conflicts(), {("alice", SHARED): "gateway", ("bob", GATEWAY): LOCAL})

        pc.succeed(f"ip route replace default via {GATEWAY} dev eth2")
        pc.wait_until_succeeds(reached_by_link(SHARED), timeout=30)
        pc.wait_until_succeeds(reached_locally(GATEWAY), timeout=30)
        boot_state_holds()
        t.assertEqual(conflicts(), AT_BOOT)

    with subtest("de même quand elle devient celle de ce PC"):
        pc.succeed(f"ip address add {ALICE}/32 dev eth2")
        alice.wait_until_fails(http(PC, source=ALICE), timeout=30)
        alice.succeed(http(PC, source=SHARED))
        t.assertEqual(conflicts(), AT_BOOT | {("alice", ALICE): "own_address"})
        pc.succeed(f"ip address del {ALICE}/32 dev eth2")
        alice.wait_until_succeeds(http(PC, source=ALICE), timeout=30)

    with subtest("un nouveau réseau local qui contient le membre est signalé"):
        pc.succeed("ip address add 10.90.0.50/24 dev eth2")
        t.assertEqual(conflicts(), AT_BOOT | {("alice", ALICE): LOCAL})
        pc.succeed(reached_by_link(ALICE))
        alice.succeed(http(PC, source=ALICE))
        pc.succeed("ip address del 10.90.0.50/24 dev eth2")
        t.assertEqual(conflicts(), AT_BOOT)

    with subtest("si le réseau ne peut pas être lu, tout est bloqué, puis revient"):
        unreadable = "/run/systemd/resolve/resolv.conf"
        pc.succeed(f"mkdir -p {unreadable}", "ip address add 192.0.2.1/32 dev eth2")
        for source in [ALICE, SHARED]:
            alice.wait_until_fails(http(PC, source=source), timeout=30)
        pc.succeed(reached_locally(SHARED))
        t.assertEqual(set(conflicts().values()), {"unreadable_network"})
        pc.succeed(f"rmdir {unreadable}")
        # Sans autre changement du réseau.
        for source in [ALICE, SHARED]:
            alice.wait_until_succeeds(http(PC, source=source), timeout=60)
        pc.succeed("ip address del 192.0.2.1/32 dev eth2")
        t.assertEqual(conflicts(), AT_BOOT)

    with subtest("une machine du réseau local n'obtient rien avec l'adresse d'un membre"):
        neighbor.succeed(f"ip address add {ALICE}/32 dev eth1")
        # Ce que NixOS ouvre au réseau local reste ouvert aux autres machines.
        neighbor.succeed(udp(PC_LOCAL, PRINTER))
        alice.execute("tcpdump -n -i wg0 -w /tmp/leak host ${addresses.pc} and port 5000 >&2 &")
        alice.wait_until_succeeds("test -e /tmp/leak")
        for source in [SHARED, ALICE]:
            for host in [PC, PC_LOCAL]:
                neighbor.fail(http(host, source=source))
                neighbor.fail(udp(host, source))
            neighbor.fail(f"ping -c1 -W2 -I {source} {PC}")
        alice.succeed("pkill tcpdump; sleep 1")
        t.assertEqual(alice.succeed("tcpdump -n -r /tmp/leak").strip(), "")
        alice.succeed(udp(PC, SHARED), http(PC, source=SHARED))
        # Ce PC se joint encore lui-même.
        pc.succeed(http(PC), http("[${addresses6.pc}]"))

    with subtest("suivre le réseau ne garde rien en marche"):
        for service in ["loquet-network", "loquetd"]:
            pc.wait_until_succeeds(
                f"test \"$(systemctl show -P ActiveState {service}.service)\" = inactive", timeout=90
            )
        pc.succeed("systemctl is-active loquet-network.socket")

    with subtest("après un redémarrage, les mêmes règles valent"):
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        boot_state_holds()
        t.assertEqual(conflicts(), AT_BOOT)
  '';
}
