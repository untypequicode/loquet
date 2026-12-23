# Deux PC du même propriétaire, reliés par leur propre lien, vérifiés avec du vrai trafic.
#
#   desktop ── maison (VLAN 1) ── server ── dehors (VLAN 2)
#                    └────── pc ──────────────┘
#
# `pc` est un portable. À la maison, il joint desktop par le réseau local. Dehors, il passe
# par `wg-home`, le lien vers la box (server), qu'un autre programme démarre et arrête.
# `wg-pair` relie les deux PC dans les deux cas. alice n'est qu'une membre de `wg-home`.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses keys;

  desktopAddress = "192.168.1.35";
  outside = "203.0.113.10";
  pairPort = 51871;
  pair = {
    pc = [
      "10.77.0.2"
      "fd77::2"
    ];
    desktop = [
      "10.77.0.1"
      "fd77::1"
    ];
  };

  echo = import ./echo.nix;
  tailscale = import ./headscale.nix { inherit (network) serverAddress; };

  # Des clés de test : un vrai secret n'irait pas dans le Nix store.
  key = name: {
    environment.etc."wireguard.key" = {
      text = keys.${name}.private;
      mode = "0400";
    };
  };
  static = address: {
    ipv4.addresses = lib.mkOverride 40 [
      {
        inherit address;
        prefixLength = 24;
      }
    ];
  };
in
{
  name = "loquet-direct-links";

  nodes = {
    server = {
      imports = [ network.nodes.server ];
      virtualisation.vlans = lib.mkForce [
        1
        2
      ];
      networking.interfaces.eth2 = static outside;
    };

    alice = {
      imports = [
        network.nodes.alice
        echo
      ];
      networking.firewall.trustedInterfaces = [ "wg0" ];
    };

    desktop = {
      imports = [
        loquetModule
        echo
        tailscale.webImage
        (key "bob")
      ];
      virtualisation.vlans = [ 1 ];
      # Loquet doit donner les mêmes accès avec Tailscale à côté.
      services.tailscale.enable = true;
      networking = {
        useDHCP = false;
        primaryIPAddress = lib.mkForce desktopAddress;
        extraHosts = lib.mkForce "";
        interfaces.eth1 = static desktopAddress // {
          ipv4.routes = [
            {
              address = "10.90.0.0";
              prefixLength = 24;
              via = network.serverAddress;
            }
          ];
          ipv4.addresses = (static desktopAddress).ipv4.addresses;
        };
        firewall.interfaces.eth1 = {
          allowedTCPPorts = [
            80
            4000
          ];
          allowedUDPPorts = [ pairPort ];
        };
      };
      services.loquet = {
        enable = true;
        links.wg-pair = {
          addresses = pair.desktop;
          privateKeyFile = "/etc/wireguard.key";
          mtu = 1280;
          listenPort = pairPort;
          server.publicKey = keys.pc.public;
        };
        ownDevices.portable = {
          link = "wg-pair";
          addresses = pair.pc;
        };
      };
    };

    pc = { pkgs, ... }: {
      imports = [
        network.nodes.pc
        echo
        (key "pc")
      ];
      environment.systemPackages = [ pkgs.tcpdump ];
      networking.interfaces.eth2 = static "203.0.113.20";
      services.loquet = {
        links = {
          wg-pair = {
            addresses = pair.pc;
            privateKeyFile = "/etc/wireguard.key";
            mtu = 1280;
            server = {
              publicKey = keys.bob.public;
              endpoint = "${desktopAddress}:${toString pairPort}";
            };
          };
          wg-home = {
            addresses = [ addresses.pc ];
            privateKeyFile = "/etc/wireguard.key";
            mtu = 1360;
            autoStart = false;
            server = {
              publicKey = keys.server.public;
              endpoint = "${outside}:51820";
            };
          };
        };
        ownDevices.Bureau = {
          link = "wg-pair";
          addresses = pair.desktop;
        };
        # La même machine, par son adresse à la maison.
        groups.maison = {
          link = "wg-home";
          members.box.devices.tour.addresses = [ desktopAddress ];
        };
      };
    };
  };

  testScript = ''
    import json

    PC, PC6 = "${builtins.head pair.pc}", "[${lib.last pair.pc}]"
    DESKTOP, DESKTOP6 = "${builtins.head pair.desktop}", "[${lib.last pair.desktop}]"
    AT_HOME = "${desktopAddress}"
    PC_HOME_LINK, ALICE = "${addresses.pc}", "${addresses.alice}"
    HOME_UNIT = "loquet-link-wg-home.service"

    def loquet(args, user="owner"):
        return f"su {user} -c 'cd /tmp; LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="root"):
        for args in commands:
            output = pc.succeed(loquet(args, user))
        return output

    def refused(args, explanation):
        status, output = pc.execute(loquet(args, "root"))
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)

    def status():
        return json.loads(run("status --json"))

    def http(host, port=80, source=None):
        interface = f"--interface {source}" if source else ""
        return f"curl -sf --noproxy '*' -m 3 {interface} http://{host}:{port}/"

    def udp(host, port=5000):
        return f"echo hello | socat -t2 - UDP:{host}:{port} | grep hello"

    def all_is_open(timeout=60):
        """Tout, dans les deux sens, y compris un port publié par Docker."""
        pc.wait_until_succeeds(http(DESKTOP), timeout=timeout)
        for source, hosts in [(pc, [DESKTOP, DESKTOP6]), (desktop, [PC, PC6])]:
            for host in hosts:
                source.succeed(http(host), http(host, 3500), udp(host))
                source.succeed(f"ping -c1 -W3 {host.strip('[]')}")
        t.assertIn("container", pc.succeed(http(DESKTOP, 8090)))

    def start_drip(machine, address, port=3600):
        """Une connexion qui reçoit des données sans arrêt."""
        file = f"/tmp/drip-{port}"
        machine.execute(f"socat -u TCP:{address}:{port} CREATE:{file} >/dev/null 2>&1 &")
        machine.wait_until_succeeds(f"test -s {file}", timeout=30)

    def grows(machine, file, timeout):
        size = machine.succeed(f"stat -c %s {file}").strip()
        machine.wait_until_succeeds(f"test $(stat -c %s {file}) -gt {size}", timeout=timeout)

    def connections_go_on(timeout=75):
        for machine, port in [(pc, 3600), (pc, 3601), (desktop, 3600)]:
            # Ce qui était déjà en route ne prouve rien.
            machine.succeed("sleep 1")
            grows(machine, f"/tmp/drip-{port}", timeout)

    def go_out():
        pc.succeed(
            "ip address flush dev eth1",
            "ip link set eth1 down",
            "ip link set eth2 up",
            "ip address replace 203.0.113.20/24 dev eth2",
            f"systemctl start {HOME_UNIT}",
        )

    def come_home():
        pc.succeed(
            "ip address flush dev eth2",
            "ip link set eth2 down",
            "ip link set eth1 up",
            "ip address replace 192.168.1.20/24 dev eth1",
            f"systemctl stop {HOME_UNIT}",
        )

    def home_link_is(state):
        shown = pc.execute(f"systemctl is-active {HOME_UNIT}")[1].strip()
        t.assertEqual(shown, state)

    def loquet_leaves_home_link(state):
        """Rien de ce que fait Loquet ne démarre ni n'arrête ce lien."""
        for command in [
            "systemctl start loquet-refresh.service",
            "systemctl reload nftables.service",
            "systemctl restart nftables.service",
            "ip address add 198.51.100.1/32 dev lo",
            "ip address del 198.51.100.1/32 dev lo",
        ]:
            pc.succeed(command)
            pc.succeed("sleep 3")
            pc.wait_until_succeeds("systemctl is-active loquet-link-wg-pair.service", timeout=30)
            home_link_is(state)

    start_all()
    for machine in [server, alice, desktop, pc]:
        machine.wait_for_unit("multi-user.target")
    desktop.succeed("docker load < /etc/web.tar.gz")
    desktop.succeed(
        "docker run -d --init --restart always --name web -p 8090:80 -p 3601:3600 web:test"
    )
    # Reçoit ce qu'envoie une connexion du réseau local.
    desktop.succeed("systemd-run -u sink socat -u TCP-LISTEN:4000 CREATE:/tmp/lan")

    with subtest("un lien qui ne démarre pas seul reste arrêté"):
        home_link_is("inactive")
        pc.fail("ip link show wg-home")
        come_home()

    with subtest("tout est ouvert entre mes PC, dans les deux sens"):
        all_is_open()
        # Preuve que le lien y est pour quelque chose.
        pc.fail(http(AT_HOME, 3500))

    with subtest("une machine de la maison n'obtient rien avec l'adresse de mon PC"):
        alice.succeed(f"ip address add {PC}/32 dev eth1", f"ip route add {DESKTOP} via {AT_HOME}")
        alice.fail(http(DESKTOP, source=PC))
        alice.succeed(f"ip address del {PC}/32 dev eth1", f"ip route del {DESKTOP}")

    with subtest("status et les noms simples montrent cet appareil"):
        t.assertEqual(
            status()["own_devices"],
            [{"name": "Bureau", "addresses": [DESKTOP, DESKTOP6.strip("[]")]}],
        )
        output = run("status", user="owner")
        t.assertIn(f"Mes PC (toujours ouvert)\n  Bureau ({DESKTOP}, {DESKTOP6.strip('[]')})", output)
        t.assertIn(f"\n  bureau: Mes PC ({DESKTOP}, {DESKTOP6.strip('[]')})", output)
        pc.succeed(http("bureau", 3500))
        desktop.succeed(http("portable", 3500))
        shown = desktop.succeed("loquet link list")
        t.assertIn("UDP ${toString pairPort}", shown)

    with subtest("un lien laissé arrêté laisse ses adresses au réseau local"):
        pc.succeed(http(AT_HOME) + " | grep -x 192.168.1.20")
        t.assertNotIn("conflicts", status())
        _, output = pc.execute(loquet("check box 80"))
        t.assertIn("Le lien « wg-home » est arrêté", output)

    run("group add amis", "group link amis wg-home", "member add amis alice")
    run(f"device add alice laptop {ALICE}", "permission add amis in tcp 80")

    with subtest("Loquet ne démarre pas ce lien, même pour une ouverture"):
        run("open amis")
        home_link_is("inactive")
        loquet_leaves_home_link("inactive")
        all_is_open()

    with subtest("un appareil de Mes PC ne peut pas être aussi à un membre"):
        refused(f"device add alice tour {DESKTOP}", "Mes PC")
        refused("member add amis bureau", "déjà un appareil de Mes PC")

    with subtest("deux liens ne passent pas l'un dans l'autre"):
        run("group add jeux", "member add jeux carl")
        # wg-pair passe dans wg-home, qui a besoin de cette adresse.
        run("group link jeux wg-pair")
        refused("device add carl tour ${outside}", "serveur WireGuard")
        run("group link jeux wg-home")
        refused("device add carl tour ${outside}", "serveur WireGuard")
        # De même à travers un lien importé, dont le serveur est chez alice.
        pc.succeed(
            "printf '[Interface]\\nPrivateKey = ${keys.pc.private}\\nAddress = 10.91.0.2\\n"
            "[Peer]\\nPublicKey = ${keys.alice.public}\\n"
            f"Endpoint = {ALICE}:51820\\nAllowedIPs = 0.0.0.0/0\\n' > /tmp/loin.conf"
        )
        run("import loin.conf", "group add loin", "member add loin dave")
        run("group link loin lq-loin", "device add dave loin-un 10.91.0.3")
        refused("device add dave loin-deux ${outside}", "serveur WireGuard")
        run("group remove loin", "group remove jeux", "link remove lq-loin")
        # Ni en choisissant le lien après coup.
        run("group add ailleurs", "member add ailleurs erin")
        run("device add erin serveur ${outside}")
        for link in ["wg-pair", "wg-home"]:
            refused(f"group link ailleurs {link}", "serveur WireGuard")
        run("group remove ailleurs")

    for port in [3600, 3601]:
        start_drip(pc, DESKTOP, port)
    start_drip(desktop, PC)
    pc.execute(
        f"(while sleep 0.2; do echo x; done | socat -u - TCP:{AT_HOME}:4000) >/dev/null 2>&1 &"
    )
    desktop.wait_until_succeeds("test -s /tmp/lan", timeout=30)

    with subtest("dehors, mes PC se joignent à travers l'autre lien, sans couper les connexions"):
        go_out()
        connections_go_on()
        all_is_open()
        pc.succeed(http(AT_HOME))

    with subtest("le lien démarré reprend les ouvertures du moment"):
        alice.wait_until_succeeds(http(PC_HOME_LINK), timeout=60)
        alice.fail(http(PC_HOME_LINK, 3500))
        # tour n'est qu'un membre sur ce lien-là.
        desktop.fail(http(PC_HOME_LINK))
        t.assertNotIn("conflicts", status())
        run("close amis")
        alice.fail(http(PC_HOME_LINK))
        loquet_leaves_home_link("active")
        connections_go_on()

    with subtest("la coupure d'urgence laisse mes PC, même à travers l'autre lien"):
        run("open amis")
        alice.wait_until_succeeds(http(PC_HOME_LINK), timeout=60)
        run("lockdown")
        alice.fail(http(PC_HOME_LINK))
        pc.fail(http(AT_HOME))
        connections_go_on()
        all_is_open()
        home_link_is("active")
        run("lockdown --lift")
        pc.wait_until_succeeds(http(AT_HOME), timeout=30)

    with subtest("fermer le groupe qui porte ce lien ne coupe pas mes PC"):
        run("close maison")
        pc.fail(http(AT_HOME))
        all_is_open()
        run("open maison")

    with subtest("de retour à la maison, tout reprend seul"):
        come_home()
        connections_go_on()
        all_is_open()
        # Née sur le réseau local, elle a été bloquée sur le lien, sans y rester liée.
        grows(desktop, "/tmp/lan", 120)
        t.assertNotIn("conflicts", status())
        go_out()
        connections_go_on()
        come_home()
        connections_go_on()

    with subtest("un autre tunnel, avec la même adresse, prend le relais du lien"):
        go_out()
        connections_go_on()
        # Comme le fait `wg-quick` pour envoyer tout le trafic par la maison.
        pc.succeed(
            f"systemctl stop {HOME_UNIT}",
            "ip link add tout type wireguard",
            "wg set tout private-key /etc/wireguard.key"
            " peer ${keys.server.public} endpoint ${outside}:51820 allowed-ips 0.0.0.0/0",
            f"ip address add {PC_HOME_LINK}/32 dev tout",
            "ip link set tout mtu 1360 up",
            f"ip route add {AT_HOME} dev tout",
        )
        connections_go_on()
        all_is_open()
        pc.succeed("ip link delete tout", f"systemctl start {HOME_UNIT}")
        connections_go_on()
        come_home()
        connections_go_on()

    with subtest("sans loquetd ni son état, mes PC restent ouverts"):
        # Le seul dossier qui l'emporte sur les unités de NixOS.
        override = "/run/systemd/system.control/loquetd.service.d"
        pc.succeed(
            "systemctl stop loquetd.socket loquetd.service",
            "rm -r /run/loquetd",
            f"mkdir -p {override}",
            f"printf '[Unit]\nConditionPathExists=/absent\n' > {override}/off.conf",
            "systemctl daemon-reload",
        )
        go_out()
        pc.succeed("systemctl restart nftables.service")
        all_is_open()
        home_link_is("active")
        pc.fail("systemctl is-active loquetd.service")
        pc.succeed(
            f"rm -r {override}",
            "systemctl daemon-reload",
            "systemctl reset-failed 'loquet*'",
            "systemctl restart loquetd.socket loquet-network.socket loquet-refresh.service",
        )

    with subtest("sans pare-feu, les liens s'arrêtent"):
        pc.succeed("systemctl stop nftables.service")
        home_link_is("inactive")
        desktop.fail(http(PC))
        pc.succeed("systemctl start nftables.service")
        home_link_is("inactive")
        come_home()
        all_is_open()

    with subtest("la coupure survit au redémarrage, mes PC aussi"):
        run("lockdown")
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        home_link_is("inactive")
        t.assertTrue(status()["lockdown"])
        come_home()
        all_is_open()
        go_out()
        all_is_open()
        alice.fail(http(PC_HOME_LINK))
        pc.fail(http(AT_HOME))

    with subtest("l'autre PC redémarre aussi, sans rien toucher"):
        desktop.shutdown()
        desktop.start()
        desktop.wait_for_unit("multi-user.target")
        desktop.wait_until_succeeds("docker ps | grep web", timeout=60)
        all_is_open(timeout=90)
  '';
}
