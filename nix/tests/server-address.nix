# Un serveur ou un relais donné par son nom garde une adresse qui marche : quand un tunnel
# complet sans IPv6 s'allume, quand le PC passe sur un réseau sans IPv6, et quand le nom mène
# ailleurs. Chaque partie est vérifiée même si une autre échoue.
#
#   pc ─── maison, IPv4 et IPv6 (VLAN 1) ── boxa ──┐
#   │                                              ├── Internet ── relay, exit
#   └───── café, IPv4 seule (VLAN 2) ────── boxb ──┘
#   alice ─────┘
#
# `exit` tient le DNS, un serveur WireGuard qui donne accès à Internet en IPv4 seule, et un
# autre dont l'adresse change.
{
  lib,
  loquetModule,
  relayImage,
}:

let
  relayNetwork = import ./relay-network.nix { inherit lib relayImage; };
  inherit (relayNetwork) relayAddress relayAddress6 static;
  # Clés sans valeur, réservées aux tests.
  inherit ((import ./network.nix { inherit lib loquetModule; }).wireguard) keys;

  exitAddress = "203.0.113.30";
  oldAddress = "203.0.113.31";
  home6 = "2001:db8:1::";

  static6 = interface: address: {
    networking.interfaces.${interface}.ipv6.addresses = [
      {
        inherit address;
        prefixLength = 64;
      }
    ];
  };

  computer = vlan: address: {
    imports = [
      loquetModule
      (import ./echo.nix)
      (static "eth1" address)
    ];
    virtualisation.vlans = [ vlan ];
    networking = {
      primaryIPAddress = lib.mkForce address;
      defaultGateway = "192.168.${toString vlan}.1";
      nameservers = [ exitAddress ];
    };
    i18n.defaultLocale = "fr_FR.UTF-8";
    services.loquet.enable = true;
  };
in
{
  name = "loquet-server-address";

  nodes = {
    inherit (relayNetwork.nodes) boxb;

    boxa = { pkgs, ... }: {
      imports = [
        relayNetwork.nodes.boxa
        (static6 "eth1" "${home6}1")
        (static6 "eth2" "2001:db8::1")
      ];
      boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;
      networking.firewall.extraForwardRules = ''iifname "eth1" oifname "eth2" accept'';
      environment.systemPackages = [ pkgs.tcpdump ];
    };

    relay = {
      imports = [ relayNetwork.nodes.relay ];
      networking.interfaces.eth1.ipv6.routes = [
        {
          address = home6;
          prefixLength = 64;
          via = "2001:db8::1";
        }
      ];
    };

    exit = {
      imports = [
        (import ./echo.nix)
        (static "eth1" exitAddress)
      ];
      virtualisation.vlans = [ 3 ];
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
      services.dnsmasq = {
        enable = true;
        resolveLocalQueries = false;
        settings = {
          no-resolv = true;
          no-hosts = true;
          local-ttl = 0;
          hostsdir = "/var/lib/names";
        };
      };
      systemd.tmpfiles.rules = [ "d /var/lib/names 0755 root root" ];
      networking = {
        primaryIPAddress = lib.mkForce exitAddress;
        firewall.enable = false;
        nftables = {
          enable = true;
          tables.exit = {
            family = "ip";
            content = ''
              chain postrouting {
                type nat hook postrouting priority srcnat;
                iifname "wg0" oifname "eth1" masquerade
              }
            '';
          };
        };
        wireguard.interfaces = {
          wg0 = {
            listenPort = 51820;
            privateKey = keys.server.private;
            ips = [ "10.90.0.1/24" ];
            peers = [
              {
                publicKey = keys.pc.public;
                allowedIPs = [ "10.90.0.2/32" ];
              }
            ];
          };
          wg1 = {
            listenPort = 51821;
            privateKey = keys.bob.private;
            ips = [ "10.92.0.1/24" ];
            peers = [
              {
                publicKey = keys.pc.public;
                allowedIPs = [ "10.92.0.2/32" ];
              }
            ];
          };
        };
      };
    };

    pc = { pkgs, ... }: {
      imports = [
        (computer 1 "192.168.1.20")
        (static6 "eth1" "${home6}20")
      ];
      virtualisation.vlans = lib.mkForce [
        1
        2
      ];
      networking = {
        defaultGateway6 = "${home6}1";
        interfaces.eth2.ipv4.addresses = lib.mkForce [ ];
      };
      environment = {
        systemPackages = [ pkgs.wireguard-tools ];
        etc."wireguard.key" = {
          text = keys.pc.private;
          mode = "0400";
        };
      };
      users.users.owner = {
        isNormalUser = true;
        linger = true;
      };
      services.loquet = {
        users = [ "owner" ];
        links = {
          wg-sortie = {
            addresses = [ "10.90.0.2" ];
            privateKeyFile = "/etc/wireguard.key";
            server = {
              publicKey = keys.server.public;
              endpoint = "${exitAddress}:51820";
            };
            fullTunnel = {
              allow = true;
              dns = [ "10.90.0.1" ];
            };
          };
          wg-nom = {
            addresses = [ "10.92.0.2" ];
            privateKeyFile = "/etc/wireguard.key";
            server = {
              publicKey = keys.bob.public;
              endpoint = "serveur.test:51821";
            };
          };
        };
        groups.nom = {
          link = "wg-nom";
          members.serveur.devices.tour.addresses = [ "10.92.0.1" ];
        };
      };
    };

    alice = computer 2 "192.168.2.30";
  };

  testScript = ''
    import json
    import time
    from contextlib import contextmanager

    RELAY, RELAY6 = "${relayAddress}", "[${relayAddress6}]"
    failed = []

    @contextmanager
    def part(name):
        """Note l'échec, et passe à la suite."""
        with subtest(name):
            try:
                yield
                print(f"CONSTAT {name} : bon")
            except Exception as error:
                print(f"CONSTAT {name} : ÉCHEC, {error}")
                failed.append(name)

    def names(**known):
        lines = "".join(f"{address} {name}.test\\n" for name, all in known.items() for address in all)
        exit.succeed(f"printf '{lines}' > /var/lib/names/hosts.new; mv /var/lib/names/hosts.new /var/lib/names/hosts")
        exit.succeed("systemctl restart dnsmasq")

    def compose(args):
        return f"cd /etc/relay && docker compose {args}"

    def run(machine, *commands):
        for args in commands:
            output = machine.succeed(f"LANG=fr_FR.UTF-8 loquet {args} 2>&1")
        return output

    def code_in(output):
        return next(word for word in output.split() if word.startswith("loquet1-"))

    def address_of(machine, member):
        for group in json.loads(machine.succeed("loquet status --json"))["groups"]:
            for known in group["members"]:
                if known["name"] == member:
                    return known["devices"][0]["addresses"][0]
        raise AssertionError(f"{member} absent")

    def endpoints(link):
        lines = pc.succeed(f"wg show {link} endpoints").splitlines()
        return {line.split("\t")[1].rsplit(":", 1)[0] for line in lines}

    def start_drip():
        """Deux téléchargements sans fin, un dans chaque sens."""
        for machine, address in [(pc, ALICE), (alice, PC)]:
            machine.succeed("pkill socat || true; rm -f /tmp/drip")
            machine.execute(f"socat -u TCP:{address}:3600 CREATE:/tmp/drip >/dev/null 2>&1 &")
            machine.wait_until_succeeds("test -s /tmp/drip", timeout=30)

    def resumes(name, limit):
        """Les mêmes téléchargements reprennent, sans être refaits. Dit en combien de temps."""
        start = time.monotonic()
        for machine in [pc, alice]:
            # Ce qui était déjà en route ne prouve rien.
            size = machine.succeed("sleep 0.5; stat -c %s /tmp/drip").strip()
            machine.wait_until_succeeds(f"test $(stat -c %s /tmp/drip) -gt $(({size} + 3))", timeout=60)
        seconds = time.monotonic() - start
        print(f"MESURE {name} : {seconds:.1f} s")
        t.assertLess(seconds, limit)

    def go(interface, address, gateway):
        other = "eth1" if interface == "eth2" else "eth2"
        pc.succeed(
            f"ip address flush dev {other}; ip link set {other} down",
            f"ip link set {interface} up; ip address replace {address}/24 dev {interface}",
            f"ip route replace default via {gateway} dev {interface}",
        )

    def go_to_cafe():
        go("eth2", "192.168.2.20", "192.168.2.1")

    def come_home():
        go("eth1", "192.168.1.20", "192.168.1.1")
        pc.succeed(
            "ip -6 address replace ${home6}20/64 dev eth1 nodad",
            "ip -6 route replace default via ${home6}1 dev eth1",
        )

    start_all()
    for machine in [boxa, boxb, relay, exit, pc, alice]:
        machine.wait_for_unit("multi-user.target")
    exit.succeed("ip address add ${oldAddress}/24 dev eth1")
    names(relais=[RELAY, RELAY6.strip("[]")], serveur=["${oldAddress}"])
    relay.wait_for_unit("docker.service")
    relay.succeed("docker load < /etc/loquet-relay.tar.gz", compose("up -d --no-build --wait"))
    first = code_in(relay.succeed(compose("exec -T loquet-relay loquet-relay invite relais.test 2>/dev/null")))
    run(pc, f"relay join {first}")
    run(alice, f"relay join {code_in(run(pc, 'relay invite alice'))}")
    pc.wait_until_succeeds("loquet relay list | grep 'alice: alice-pc'", timeout=30)
    PC, ALICE = address_of(alice, "relais-pc"), address_of(pc, "alice")
    for machine in [pc, alice]:
        run(machine, "permission add relais in tcp 3600", "open relais")
    alice.wait_until_succeeds(f"ping -c1 -W2 {PC}", timeout=60)
    # Le cas de départ : ce PC préfère l'IPv6.
    t.assertEqual(endpoints("lq-relais"), {RELAY6})
    pc.wait_until_succeeds("ping -c1 -W2 10.92.0.1", timeout=60)

    with part("un tunnel sans IPv6 ne coupe pas le relais, ni dans un sens ni dans l'autre"):
        start_drip()
        boxa.succeed(
            "systemd-run -u dns -E PATH=/run/current-system/sw/bin"
            " sh -c 'exec tcpdump -lnni eth1 port 53 > /tmp/dns'"
        )
        boxa.wait_until_succeeds("journalctl -u dns | grep 'listening on eth1'", timeout=20)
        run(pc, "vpn on wg-sortie")
        boxa.succeed("echo -n > /tmp/dns")
        resumes("vpn on", 15)
        t.assertEqual(endpoints("lq-relais"), {RELAY})
        pc.succeed(f"ping -c1 -W2 {ALICE}")
        t.assertEqual(boxa.succeed("sleep 5; cat /tmp/dns"), "")
        run(pc, "vpn off")
        resumes("vpn off", 15)
        for _ in range(2):
            run(pc, "vpn on wg-sortie", "vpn off")
        resumes("vpn on et off à la suite", 20)

    with part("le relais suit d'un réseau avec IPv6 à un réseau sans, et retour"):
        # Repart de l'IPv6.
        run(pc, "vpn off") if json.loads(run(pc, "status --json")).get("full_tunnel") else None
        pc.succeed("systemctl restart loquet-imported-link@lq-relais.service")
        pc.wait_until_succeeds(f"ping -c1 -W2 {ALICE}", timeout=60)
        t.assertEqual(endpoints("lq-relais"), {RELAY6})
        start_drip()
        go_to_cafe()
        resumes("au café, sans IPv6", 20)
        t.assertEqual(endpoints("lq-relais"), {RELAY})
        come_home()
        resumes("de retour", 20)

    with part("un tunnel allumé puis un changement de réseau"):
        start_drip()
        run(pc, "vpn on wg-sortie")
        go_to_cafe()
        resumes("au café pendant le tunnel", 30)
        come_home()
        resumes("de retour pendant le tunnel", 30)
        run(pc, "vpn off")
        resumes("vpn off après deux réseaux", 15)

    with part("un DNS muet ne retarde ni une coupure ni une ouverture"):
        exit.succeed("nft add table ip silence", "nft 'add chain ip silence in { type filter hook input priority -10; }'",
                     "nft add rule ip silence in udp dport 53 drop", "nft add rule ip silence in tcp dport 53 drop")
        try:
            pc.succeed("rm -f /run/loquetd/server-addresses.json")
            go_to_cafe()
            pc.sleep(3)
            for command in ["lockdown", "lockdown --lift", "open relais", "status"]:
                start = time.monotonic()
                run(pc, command)
                t.assertLess(time.monotonic() - start, 4, command)
        finally:
            exit.succeed("nft delete table ip silence")
            come_home()
        alice.wait_until_succeeds(f"ping -c1 -W2 {PC}", timeout=90)

    with part("un partage suit son lien, téléchargement compris"):
        pc.wait_for_unit("user@1000.service")
        pc.succeed("head -c 80000000 /dev/urandom > /home/owner/film.mkv; chown owner /home/owner/film.mkv")
        pc.succeed("su owner -c 'loquet share /home/owner/film.mkv --with alice'")
        url = f"http://{PC}:8000/film.mkv"
        alice.wait_until_succeeds(f"curl -sfI -m 5 {url}", timeout=30)
        alice.succeed(f"curl -sf --limit-rate 2M -o /tmp/film {url} >/dev/null 2>&1 & disown")
        alice.wait_until_succeeds("test $(stat -c %s /tmp/film) -gt 1000000", timeout=30)
        run(pc, "vpn on wg-sortie", "vpn off")
        go_to_cafe()
        pc.sleep(8)
        come_home()
        alice.wait_until_fails("pgrep curl", timeout=120)
        t.assertEqual(alice.succeed("sha256sum < /tmp/film"), pc.succeed("sha256sum < /home/owner/film.mkv"))
        pc.succeed("su owner -c 'loquet share stop'")
        alice.fail(f"curl -sfI -m 5 {url}")

    with part("rien ne tourne quand tout va bien"):
        pc.wait_until_succeeds(
            "test \"$(systemctl show -P ActiveState loquet-servers.service)\" = inactive", timeout=60
        )
        pc.succeed("systemctl is-active loquet-servers.timer")
        peak = pc.succeed("systemctl show -P MemoryPeak loquet-servers.service").strip()
        print(f"MESURE mémoire : {peak} octets")

    with part("un nom qui mène ailleurs est suivi"):
        pc.succeed("ping -c1 -W2 10.92.0.1")
        t.assertEqual(endpoints("wg-nom"), {"${oldAddress}"})
        exit.succeed("ip address del ${oldAddress}/24 dev eth1")
        names(relais=[RELAY, RELAY6.strip("[]")], serveur=["${exitAddress}"])
        start = time.monotonic()
        pc.wait_until_succeeds("ping -c1 -W2 10.92.0.1", timeout=420)
        print(f"MESURE nouvelle adresse du serveur : {time.monotonic() - start:.0f} s")
        t.assertEqual(endpoints("wg-nom"), {"${exitAddress}"})
        # Les autres liens n'ont pas bougé.
        t.assertEqual(endpoints("wg-sortie"), {"${exitAddress}"})

    t.assertEqual(failed, [])
  '';
}
