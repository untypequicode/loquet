# Deux PC derrière des box qui bloquent tout ce qui entre, joints par le relais, vérifiés avec
# du vrai trafic.
#
#   pc ─── maison (VLAN 1) ── boxa ──┐
#   │                                ├── Internet (VLAN 3) ── relay, bob
#   └───── (VLAN 2) ───────── boxb ──┘
#   alice ────┘
#
# `relay` n'a rien de Loquet : seulement Docker, l'image et relay/compose.yaml. `pc` peut
# passer d'une box à l'autre. `bob` a un WireGuard ordinaire, sans box.
{
  lib,
  loquetModule,
  relayImage,
}:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network.wireguard) addresses keys;

  relayAddress = "203.0.113.10";
  relayAddress6 = "2001:db8::10";
  port = 51877;

  # Sans valeur, réservée à ce test.
  presharedKey = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=";

  static = interface: address: {
    networking = {
      useDHCP = false;
      extraHosts = lib.mkForce "";
      interfaces.${interface}.ipv4.addresses = lib.mkForce [
        {
          inherit address;
          prefixLength = 24;
        }
      ];
    };
  };

  box = vlan: lan: internet: {
    imports = [
      (static "eth1" lan)
      (static "eth2" internet)
    ];
    virtualisation.vlans = [
      vlan
      3
    ];
    networking = {
      primaryIPAddress = lib.mkForce internet;
      nftables.enable = true;
      # Rien n'entre qui ne réponde à une demande de la maison.
      firewall.filterForward = true;
      nat = {
        enable = true;
        externalInterface = "eth2";
        internalInterfaces = [ "eth1" ];
      };
    };
  };

  # Un PC avec Loquet. Des clés de test : un vrai secret n'irait pas dans le Nix store.
  computer =
    name:
    { pkgs, ... }:
    {
      imports = [
        loquetModule
        (import ./echo.nix)
      ];
      virtualisation.diskSize = 2048;
      environment = {
        etc =
          lib.mapAttrs
            (_: text: {
              inherit text;
              mode = "0400";
            })
            {
              "wireguard.key" = keys.${name}.private;
              "preshared.key" = presharedKey;
            };
        systemPackages = [
          pkgs.iperf3
          pkgs.wireguard-tools
        ];
      };
      services.loquet = {
        enable = true;
        users = [ "owner" ];
        links.wg-relay = {
          addresses = [ addresses.${name} ];
          privateKeyFile = "/etc/wireguard.key";
          server = {
            publicKey = keys.server.public;
            endpoint = "${relayAddress}:${toString port}";
            relay = true;
          };
        };
      };
      users.users.owner.isNormalUser = true;
    };
in
{
  name = "loquet-relay";

  nodes = {
    boxa = box 1 "192.168.1.1" "203.0.113.1";
    boxb = box 2 "192.168.2.1" "203.0.113.2";

    relay = { pkgs, ... }: {
      imports = [ (static "eth1" relayAddress) ];
      virtualisation = {
        # De quoi garder la capture.
        diskSize = 4096;
        vlans = [ 3 ];
        docker.enable = true;
      };
      networking = {
        primaryIPAddress = lib.mkForce relayAddress;
        interfaces.eth1.ipv6.addresses = [
          {
            address = relayAddress6;
            prefixLength = 64;
          }
        ];
      };
      environment = {
        etc = {
          "loquet-relay.tar.gz".source = relayImage;
          "relay/compose.yaml".source = ../../relay/compose.yaml;
          "relay.key" = {
            text = keys.server.private;
            mode = "0400";
          };
        };
        systemPackages = [ pkgs.tcpdump ];
      };
    };

    pc = {
      imports = [
        (computer "pc")
        (static "eth1" "192.168.1.20")
      ];
      virtualisation.vlans = [
        1
        2
      ];
      networking = {
        primaryIPAddress = lib.mkForce "192.168.1.20";
        defaultGateway = "192.168.1.1";
        interfaces.eth2.ipv4.addresses = lib.mkForce [ ];
      };
      i18n.defaultLocale = "fr_FR.UTF-8";
      services.loquet.groups.amis = {
        link = "wg-relay";
        incoming.tcp = [ 80 ];
        members = {
          alice.devices.laptop = {
            addresses = [ addresses.alice ];
            publicKey = keys.alice.public;
            presharedKeyFile = "/etc/preshared.key";
          };
          bob.devices.portable = {
            addresses = [ addresses.bob ];
            publicKey = keys.bob.public;
          };
        };
      };
    };

    alice = {
      imports = [
        (computer "alice")
        (static "eth1" "192.168.2.30")
      ];
      virtualisation.vlans = [ 2 ];
      networking = {
        primaryIPAddress = lib.mkForce "192.168.2.30";
        defaultGateway = "192.168.2.1";
      };
      # Tout est ouvert de ce côté-ci.
      services.loquet.ownDevices.tour = {
        link = "wg-relay";
        addresses = [ addresses.pc ];
        publicKey = keys.pc.public;
        presharedKeyFile = "/etc/preshared.key";
      };
    };

    bob = { pkgs, ... }: {
      imports = [
        (static "eth1" "203.0.113.40")
        (import ./echo.nix)
      ];
      virtualisation.vlans = [ 3 ];
      networking = {
        primaryIPAddress = lib.mkForce "203.0.113.40";
        firewall.trustedInterfaces = [ "wg0" ];
        interfaces.eth1.ipv6.addresses = [
          {
            address = "2001:db8::40";
            prefixLength = 64;
          }
        ];
        wireguard.interfaces.wg0 = {
          ips = [ "${addresses.bob}/32" ];
          privateKey = keys.bob.private;
          peers =
            map
              (peer: {
                inherit (peer) publicKey allowedIPs;
                endpoint = "[${relayAddress6}]:${toString port}";
                persistentKeepalive = 25;
              })
              [
                {
                  publicKey = keys.server.public;
                  allowedIPs = [ ];
                }
                {
                  publicKey = keys.pc.public;
                  allowedIPs = [ "${addresses.pc}/32" ];
                }
              ];
        };
      };
      environment.systemPackages = [
        pkgs.tcpdump
        pkgs.wireguard-tools
      ];
    };
  };

  testScript = ''
    import json
    import time

    PC, ALICE, BOB = "${addresses.pc}", "${addresses.alice}", "${addresses.bob}"
    KEYS = {
        "pc": "${keys.pc.public}",
        "alice": "${keys.alice.public}",
        "bob": "${keys.bob.public}",
        "relay": "${keys.server.public}",
    }
    VOLUME = "/var/lib/docker/volumes/relay_relay_data/_data"

    def compose(args):
        return f"cd /etc/relay && docker compose {args}"

    def admin(args):
        return relay.succeed(compose(f"exec -T loquet-relay loquet-relay {args}"))

    def allow(a, b):
        admin(f"allow {KEYS[a]} {KEYS[b]}")

    def online():
        shown = admin("show").splitlines()
        return {name for name, key in KEYS.items() if any(l.startswith(f"{key} (online") for l in shown)}

    def http(host, port=80):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def loquet(args):
        return f"su owner -c 'cd /tmp; LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def recovery(name, machine, command, limit):
        """Le temps qu'il faut pour que tout reprenne seul."""
        start = time.monotonic()
        machine.wait_until_succeeds(f"timeout 1 {command}", timeout=limit)
        seconds = time.monotonic() - start
        print(f"MESURE {name} : {seconds:.1f} s")
        return seconds

    def go(interface, address, gateway):
        """Débranche ce PC et le branche sur une autre box."""
        other = "eth1" if interface == "eth2" else "eth2"
        pc.succeed(
            f"ip address flush dev {other}; ip link set {other} down",
            f"ip link set {interface} up; ip address replace {address}/24 dev {interface}",
            f"ip route replace default via {gateway} dev {interface}",
        )

    start_all()
    for machine in [boxa, boxb, relay, pc, alice, bob]:
        machine.wait_for_unit("multi-user.target")
    relay.wait_for_unit("docker.service")

    with subtest("le relais démarre avec Docker Compose, et crée sa clé une seule fois"):
        relay.succeed("docker load < /etc/loquet-relay.tar.gz")
        relay.succeed(compose("up -d --no-build --wait"))
        key = admin("show").splitlines()[0].split()[-1]
        relay.succeed(compose("restart"))
        t.assertIn(key, admin("show"))
        t.assertEqual(relay.succeed(f"stat -c '%a %u' {VOLUME}/private.key").strip(), "600 65532")
        # Celle que connaît la config des PC.
        relay.succeed(
            compose("stop"),
            f"cat /etc/relay.key > {VOLUME}/private.key",
            compose("up -d --no-build --wait"),
        )
        t.assertIn(KEYS["relay"], admin("show"))

    with subtest("son conteneur n'a aucun droit"):
        container = json.loads(relay.succeed("docker inspect relay-loquet-relay-1"))[0]
        host = container["HostConfig"]
        t.assertEqual(container["Config"]["User"], "65532:65532")
        t.assertEqual((host["ReadonlyRootfs"], host["CapDrop"]), (True, ["ALL"]))
        t.assertEqual(host["SecurityOpt"], ["no-new-privileges:true"])
        t.assertEqual(host["Memory"], 32 * 1024 * 1024)
        t.assertEqual(container["State"]["Health"]["Status"], "healthy")
        status = relay.succeed("cat /proc/$(pidof loquet-relay)/status")
        t.assertIn("CapEff:\t0000000000000000", status)

    with subtest("les box ne laissent rien entrer"):
        bob.succeed("ip route add 192.168.1.0/24 via 203.0.113.1")
        bob.succeed("ip route add 192.168.2.0/24 via 203.0.113.2")
        bob.fail("ping -c1 -W2 192.168.1.20")
        bob.fail("ping -c1 -W2 192.168.2.30")

    with subtest("une clé inconnue n'obtient rien, même en connaissant le relais"):
        pc.fail(f"ping -c1 -W2 {ALICE}")
        t.assertEqual(online(), set())
        t.assertEqual(bob.succeed("wg show wg0 latest-handshakes | cut -f2 | sort -u").strip(), "0")

    with subtest("deux PC permis se joignent, sans rien redémarrer"):
        allow("pc", "alice")
        alice.wait_until_succeeds(http(PC), timeout=60)
        pc.wait_until_succeeds(f"ping -c1 -W2 {ALICE}", timeout=30)
        pc.succeed(http(ALICE, 3500))
        # Loquet décide seul de ce qui entre.
        alice.fail(http(PC, 3500))
        t.assertEqual(online(), {"pc", "alice"})
        t.assertIn("mtu 1420", pc.succeed("ip link show dev wg-relay"))
        pc.succeed(f"ping -c1 -W2 -M do -s 1392 {ALICE}")

    with subtest("le relais n'a aucune adresse sur le lien"):
        allowed = pc.succeed("wg show wg-relay allowed-ips").splitlines()
        t.assertIn(f"{KEYS['relay']}\t(none)", allowed)
        t.assertIn(f"{KEYS['alice']}\t{ALICE}/32", allowed)

    with subtest("une grande copie arrive entière, et le relais n'en voit rien"):
        alice.succeed("(yes LOQUET-TEMOIN || true) | head -c 200M > /tmp/copie")
        alice.succeed("systemd-run -u copie socat -U TCP-LISTEN:4000,fork,reuseaddr OPEN:/tmp/copie")
        relay.succeed("systemd-run -u capture tcpdump -i any -s 0 -w /tmp/capture 'udp or tcp or icmp'")
        relay.wait_until_succeeds("test -s /tmp/capture", timeout=20)
        pc.succeed(f"socat -u TCP:{ALICE}:4000 CREATE:/tmp/copie", timeout=300)
        # Preuve que la capture verrait un contenu en clair.
        bob.succeed("ping -c3 -p 4c4f51554554 ${relayAddress}")
        relay.succeed("sleep 2; systemctl stop capture")
        t.assertEqual(alice.succeed("sha256sum /tmp/copie"), pc.succeed("sha256sum /tmp/copie"))
        packets = int(relay.succeed("tcpdump -r /tmp/capture -n udp port ${toString port} 2>/dev/null | wc -l"))
        t.assertGreater(packets, 100000)
        relay.succeed("grep -qa LOQUETLOQUET /tmp/capture")
        relay.fail("grep -qa LOQUET-TEMOIN /tmp/capture")
        relay.fail("grep -qa TEMOIN /tmp/capture")
        relay.succeed("rm /tmp/capture")

    with subtest("débit et mémoire"):
        alice.succeed("systemd-run -u iperf iperf3 -s")
        alice.wait_until_succeeds("ss -ltn | grep -q :5201", timeout=20)
        for name, options in [("aller", ""), ("retour", "-R")]:
            result = json.loads(pc.succeed(f"iperf3 -J -t 8 {options} -c {ALICE}"))
            speed = result["end"]["sum_received"]["bits_per_second"]
            print(f"MESURE débit, {name} : {speed / 1e6:.0f} Mbit/s")
        shown = relay.succeed("docker stats --no-stream --format '{{.MemUsage}}'")
        print(f"MESURE mémoire : {shown.strip()}")
        peak = relay.succeed("grep VmHWM /proc/$(pidof loquet-relay)/status")
        print(f"MESURE mémoire au plus haut : {peak.strip()}")

    with subtest("deux PC qui voient le même ne se voient pas"):
        allow("pc", "bob")
        # bob passe par IPv6, pc par IPv4.
        bob.wait_until_succeeds(http(PC), timeout=60)
        pc.succeed(http(BOB))
        bob.succeed("wg set wg0 peer ${keys.alice.public} endpoint '[${relayAddress6}]:${toString port}'"
                    f" allowed-ips {ALICE}/32; ip route replace {ALICE} dev wg0")
        bob.fail(f"ping -c2 -W3 {ALICE}")
        shown = bob.succeed("wg show wg0 latest-handshakes").splitlines()
        t.assertIn(f"{KEYS['alice']}\t0", shown)

    with subtest("status, check et la liste des liens disent que c'est un relais"):
        output = pc.succeed(loquet("link list"))
        t.assertIn("wg-relay (${addresses.pc}, ${relayAddress}:${toString port}), relais, NixOS", output)
        t.assertIn("Oui", pc.succeed(loquet("check alice 80")))
        t.assertNotIn("conflicts", json.loads(pc.succeed(loquet("status --json"))))
        # Une adresse sans clé, dans un groupe limité.
        pc.succeed("loquet group add jeux", "loquet member add jeux carl")
        pc.succeed("loquet device add carl tour 10.90.0.9", "loquet permission add jeux in tcp 80")
        pc.succeed("loquet open jeux")
        t.assertIn("à quelle clé", pc.execute(loquet("check carl 80"))[1])
        # Et une adresse connue, dont l'ouverture se ferme sans toucher aux autres.
        pc.succeed("loquet close jeux", "loquet group remove jeux")
        alice.succeed(http(PC))

    with subtest("fermer et rouvrir le groupe suit sur le lien"):
        pc.succeed(loquet("close amis"))
        alice.fail(http(PC))
        pc.succeed(loquet("open amis"))
        alice.wait_until_succeeds(http(PC), timeout=20)

    with subtest("retirer une paire la coupe tout de suite"):
        admin(f"remove {KEYS['pc']} {KEYS['bob']}")
        bob.fail(http(PC))
        t.assertNotIn(KEYS["bob"], admin("show"))
        alice.succeed(http(PC))
        # Son ancienne session avec le relais ne vaut plus rien.
        allow("pc", "bob")
        bob.succeed("systemctl restart 'wireguard-wg0*'")
        bob.wait_until_succeeds(http(PC), timeout=30)

    with subtest("un PC qui change de réseau est joignable sans rien faire"):
        go("eth2", "192.168.2.20", "192.168.2.1")
        seconds = recovery("changement de réseau", alice, f"ping -c1 -W1 {PC}", 60)
        t.assertLess(seconds, 30)
        bob.wait_until_succeeds(http(PC), timeout=30)
        go("eth1", "192.168.1.20", "192.168.1.1")
        recovery("retour au premier réseau", alice, f"ping -c1 -W1 {PC}", 60)

    with subtest("sans Loquet pour s'en apercevoir, le maintien de connexion suffit"):
        pc.succeed("systemctl stop loquet-network.socket loquetd.socket loquetd.service")
        go("eth2", "192.168.2.20", "192.168.2.1")
        recovery("changement de réseau, sans loquetd", alice, f"ping -c1 -W1 {PC}", 60)
        go("eth1", "192.168.1.20", "192.168.1.1")
        pc.succeed("systemctl start loquetd.socket loquet-network.socket")
        alice.wait_until_succeeds(f"ping -c1 -W1 {PC}", timeout=60)

    with subtest("après un redémarrage du relais, tout reprend vite"):
        for name, command in [
            ("redémarrage", compose("restart")),
            ("mise à jour", compose("down") + " && docker compose up -d --no-build"),
            ("arrêt brutal", "sleep 11; " + compose("kill") + " && docker compose up -d --no-build"),
        ]:
            relay.succeed(command)
            t.assertLess(recovery(name, alice, f"ping -c1 -W1 {PC}", 60), 30)
            bob.wait_until_succeeds(http(PC), timeout=60)
        state = relay.succeed("docker inspect -f '{{.State.ExitCode}}' relay-loquet-relay-1")
        t.assertEqual(state.strip(), "0")

    with subtest("le relais s'arrête proprement, tout de suite"):
        start = time.monotonic()
        relay.succeed(compose("stop"))
        t.assertLess(time.monotonic() - start, 5)
        t.assertEqual(
            relay.succeed("docker inspect -f '{{.State.ExitCode}}' relay-loquet-relay-1").strip(), "0"
        )
        alice.fail(http(PC))
        relay.succeed(compose("start"))
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("après un redémarrage des PC aussi"):
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("les journaux ne contiennent aucune clé privée"):
        for secret in ["${keys.pc.private}", "${presharedKey}"]:
            for machine in [pc, alice]:
                machine.fail(f"journalctl --no-pager -o cat | grep -F -- '{secret}'")
        relay.fail("docker logs relay-loquet-relay-1 2>&1 | grep -Ff /etc/relay.key")
  '';
}
