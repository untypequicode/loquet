# Un membre joint par un relais pendant un tunnel complet sur un autre lien. Le relais et les
# box de `relay-network.nix`, et un serveur WireGuard qui donne accès à Internet.
{
  lib,
  loquetModule,
  relayImage,
}:

let
  relayNetwork = import ./relay-network.nix { inherit lib relayImage; };
  inherit (relayNetwork) relayAddress static;
  # Clés sans valeur, réservées aux tests.
  inherit ((import ./network.nix { inherit lib loquetModule; }).wireguard) keys;

  exitAddress = "203.0.113.30";
  exitPort = 51820;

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
    };
    i18n.defaultLocale = "fr_FR.UTF-8";
    services.loquet.enable = true;
  };
in
{
  name = "loquet-full-tunnel-relay";

  nodes = {
    inherit (relayNetwork.nodes) boxb relay;

    boxa = { pkgs, ... }: {
      imports = [ relayNetwork.nodes.boxa ];
      environment.systemPackages = [ pkgs.tcpdump ];
    };

    exit = {
      imports = [
        (import ./echo.nix)
        (static "eth1" exitAddress)
      ];
      virtualisation.vlans = [ 3 ];
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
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
        wireguard.interfaces.wg0 = {
          listenPort = exitPort;
          privateKey = keys.server.private;
          ips = [ "10.90.0.1/24" ];
          peers = [
            {
              publicKey = keys.pc.public;
              allowedIPs = [ "10.90.0.2/32" ];
            }
          ];
        };
      };
    };

    pc = { pkgs, ... }: {
      imports = [ (computer 1 "192.168.1.20") ];
      environment.systemPackages = [ pkgs.wireguard-tools ];
      environment.etc."wireguard.key" = {
        text = keys.pc.private;
        mode = "0400";
      };
      services.loquet.links.wg-sortie = {
        addresses = [ "10.90.0.2" ];
        privateKeyFile = "/etc/wireguard.key";
        server = {
          publicKey = keys.server.public;
          endpoint = "${exitAddress}:${toString exitPort}";
        };
        fullTunnel.allow = true;
      };
    };
    alice = computer 2 "192.168.2.30";
  };

  testScript = ''
    import json

    def compose(args):
        return f"cd /etc/relay && docker compose {args}"

    def loquet(args):
        return f"LANG=fr_FR.UTF-8 loquet {args} 2>&1"

    def run(machine, *commands):
        for args in commands:
            output = machine.succeed(loquet(args))
        return output

    def code_in(output):
        return next(word for word in output.split() if word.startswith("loquet1-"))

    def address_of(machine, member):
        for group in json.loads(machine.succeed("loquet status --json"))["groups"]:
            for known in group["members"]:
                if known["name"] == member:
                    return known["devices"][0]["addresses"][0]
        raise AssertionError(f"{member} absent")

    def http(host):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:80/"

    def start_drip(machine, address):
        """Une connexion qui reçoit des données sans arrêt."""
        machine.execute(f"socat -u TCP:{address}:3600 CREATE:/tmp/drip >/dev/null 2>&1 &")
        machine.wait_until_succeeds("test -s /tmp/drip", timeout=30)

    def connections_go_on(timeout=40):
        for machine in [pc, alice]:
            size = machine.succeed("sleep 1; stat -c %s /tmp/drip").strip()
            machine.wait_until_succeeds(f"test $(stat -c %s /tmp/drip) -gt {size}", timeout=timeout)

    def exits_by(address):
        """Le serveur se joint lui-même par son tunnel : il voit alors l'adresse du lien."""
        pc.wait_until_succeeds(http("${exitAddress}") + f" | grep -x {address}", timeout=30)

    def sync_works(member):
        """Le relais répond à loquetd : lui seul peut enregistrer une invitation."""
        code = code_in(run(pc, f"relay invite {member}"))
        assert code
        run(pc, f"relay cancel {member}")

    start_all()
    for machine in [boxa, boxb, relay, exit, pc, alice]:
        machine.wait_for_unit("multi-user.target")
    relay.wait_for_unit("docker.service")
    relay.succeed("docker load < /etc/loquet-relay.tar.gz", compose("up -d --no-build --wait"))

    first = code_in(relay.succeed(compose("exec -T loquet-relay loquet-relay invite ${relayAddress} 2>/dev/null")))
    run(pc, f"relay join {first}")
    run(alice, f"relay join {code_in(run(pc, 'relay invite alice'))}")
    pc.wait_until_succeeds("loquet relay list | grep 'alice: alice-pc'", timeout=30)
    PC, ALICE = address_of(alice, "relais-pc"), address_of(pc, "alice")
    for machine in [pc, alice]:
        run(machine, "permission add relais in tcp 80", "permission add relais in tcp 3600", "open relais")
    alice.wait_until_succeeds(http(PC), timeout=60)
    start_drip(pc, ALICE)
    start_drip(alice, PC)
    exits_by("203.0.113.1")

    with subtest("un lien par relais ne peut pas être un tunnel complet"):
        status, output = pc.execute(loquet("vpn on lq-relais"))
        t.assertEqual(status, 1)
        t.assertIn("passe par un relais", output)
        t.assertNotIn("lq-relais", run(pc, "vpn list"))

    with subtest("les membres du relais restent joints quand le tunnel s'allume, et à travers lui"):
        run(pc, "vpn on wg-sortie")
        exits_by("10.90.0.2")
        connections_go_on()
        # Rien vers le relais en dehors du tunnel, pas même chiffré.
        boxa.succeed(
            "systemd-run -u beside -E PATH=/run/current-system/sw/bin"
            " sh -c 'exec tcpdump -lnni eth1 host ${relayAddress} > /tmp/beside'"
        )
        boxa.wait_until_succeeds("journalctl -u beside | grep 'listening on eth1'", timeout=20)
        connections_go_on()
        pc.succeed(http(ALICE))
        alice.succeed(http(PC))
        sync_works("bob")
        pc.succeed("systemctl restart nftables.service")
        pc.wait_until_succeeds(http(ALICE), timeout=60)
        exits_by("10.90.0.2")
        sync_works("carl")
        t.assertEqual(boxa.succeed("sleep 2; cat /tmp/beside"), "")

    with subtest("le blocage ne donne pas la parole aux autres comptes"):
        control = pc.succeed("wg show lq-relais allowed-ips").splitlines()
        control = next(l.split("\t")[1] for l in control if l.endswith(".0.1/32")).split("/")[0]
        pc.fail(f"echo hello | socat -t1 - UDP:{control}:51877")

    with subtest("et quand il s'éteint"):
        for machine in [pc, alice]:
            machine.succeed("pkill socat || true; rm -f /tmp/drip")
        start_drip(pc, ALICE)
        start_drip(alice, PC)
        run(pc, "vpn off")
        exits_by("203.0.113.1")
        connections_go_on()
        sync_works("dora")
  '';
}
