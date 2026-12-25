# Le tunnel complet sur un portable ordinaire : NetworkManager, systemd-resolved, et des
# serveurs DNS chiffrés choisis pour tout le PC. Avec ce qui pourrait le gêner : un domaine
# propre au réseau local, un conteneur de NixOS, un systemd-resolved bloqué, et une mise à
# jour ou un retrait de Loquet.
{ lib, loquetModule }:

let
  internet = import ./internet.nix { inherit lib loquetModule; };
  inherit (internet) addresses keys;

  publicDns = "1.1.1.1";
  toPublicDns = {
    networking.interfaces.eth1.ipv4.routes = [
      {
        address = publicDns;
        prefixLength = 32;
        via = addresses.web;
      }
    ];
  };

  # Un certificat de test : la clé n'a aucune valeur.
  certificate =
    pkgs:
    pkgs.runCommand "test-certificate" { nativeBuildInputs = [ pkgs.openssl ]; } ''
      mkdir $out
      openssl req -x509 -newkey rsa:2048 -sha256 -days 36500 -nodes \
        -subj /CN=dns.test -addext subjectAltName=DNS:dns.test \
        -out $out/cert.pem -keyout $out/key.pem
    '';
in
{
  name = "loquet-full-tunnel-networkmanager";

  nodes = internet.nodes // {
    maison = {
      imports = [
        internet.nodes.maison
        toPublicDns
      ];
      services.dnsmasq.settings.address = [ "/nas.corp.example/192.0.2.99" ];
    };

    box = {
      imports = [ internet.nodes.box ];
      networking.interfaces.eth2.ipv4.routes = [
        {
          address = publicDns;
          prefixLength = 32;
          via = addresses.web;
        }
      ];
      services.dnsmasq.settings = {
        interface = [ "eth1" ];
        dhcp-range = [ "192.168.1.20,192.168.1.20,2m" ];
        dhcp-option = [
          "option:router,${addresses.box}"
          "option:dns-server,${addresses.box}"
          "option:domain-name,corp.example"
          # Une plage immense annoncée sans passerelle.
          "option:classless-static-route,0.0.0.0/0,${addresses.box},10.0.0.0/8,0.0.0.0"
        ];
      };
    };

    web = { pkgs, ... }: {
      imports = [ internet.nodes.web ];
      networking.interfaces.lo.ipv4.addresses = [
        {
          address = publicDns;
          prefixLength = 32;
        }
      ];
      services.unbound = {
        enable = true;
        resolveLocalQueries = false;
        settings.server = {
          interface = [
            "${publicDns}@53"
            "${publicDns}@853"
          ];
          access-control = [ "0.0.0.0/0 allow" ];
          tls-service-key = "${certificate pkgs}/key.pem";
          tls-service-pem = "${certificate pkgs}/cert.pem";
          local-zone = [ "test. static" ];
          local-data = [ ''"qui.test. 0 IN A 192.0.2.80"'' ];
        };
      };
    };

    pc = {
      imports = [ internet.nodes.pc ];
      networking = {
        defaultGateway = lib.mkForce null;
        defaultGateway6 = lib.mkForce null;
        nameservers = lib.mkForce [ ];
        interfaces = lib.mkForce { };
        networkmanager = {
          enable = true;
          unmanaged = [ "interface-name:eth0" ];
          settings.main.no-auto-default = "*";
          ensureProfiles.profiles.lan = {
            connection = {
              id = "lan";
              type = "ethernet";
              interface-name = "eth1";
              autoconnect = true;
            };
            ipv4.method = "auto";
            ipv6 = {
              method = "manual";
              address1 = "${addresses.pc6}/64,${addresses.box6}";
            };
          };
        };
      };
      services.resolved = {
        enable = true;
        settings.Resolve = {
          DNS = [ "${publicDns}#dns.test" ];
          DNSOverTLS = "opportunistic";
          DNSSEC = "false";
          FallbackDNS = "";
        };
      };
      services.loquet = {
        links.wg-maison = {
          addresses = [
            "10.90.0.2"
            "fd90::2"
          ];
          privateKeyFile = "/etc/wireguard.key";
          server = {
            publicKey = keys.maison.public;
            endpoint = "${addresses.maison}:${toString internet.port}";
          };
          fullTunnel = {
            allow = true;
            dns = [ "10.90.0.1" ];
          };
        };
        groups.famille = {
          link = "wg-maison";
          members.maison.devices.serveur.addresses = [ "10.90.0.1" ];
        };
      };

      specialisation = {
        # Une mise à jour qui change la config de Loquet et le pare-feu.
        change.configuration = {
          services.loquet.links.wg-maison.mtu = 1400;
          networking.firewall.allowedTCPPorts = [ 8080 ];
        };
        sans-loquet.configuration.services.loquet.enable = lib.mkForce false;
      };
    };
  };

  testScript = internet.helpers + ''
    ANSWERS["web"] = "192.0.2.80"
    SWITCH = "/run/booted-system/specialisation/{}/bin/switch-to-configuration test"

    def works(timeout=60):
        exits_by(MAISON, MAISON6, timeout=timeout)
        dns_answers("maison", timeout=timeout)

    def dns():
        shown = pc.succeed("resolvectl dns; resolvectl domain")
        # Un lien relancé par le test a un autre numéro, et un conteneur retiré peut rester.
        lines = [line.split("(", 1)[-1] for line in shown.splitlines()]
        return sorted(line for line in lines if not line.startswith("ve-c"))

    def network_wakes():
        return int(pc.succeed("journalctl -b -u loquet-network.service | grep -c 'Finished' || true"))

    start_all()
    for machine in [box, maison, bureau, web, pc]:
        machine.wait_for_unit("multi-user.target")

    with subtest("en direct, le DNS du réseau local répond, et la recherche le voit"):
        exits_by(DIRECT, DIRECT6, timeout=90)
        pc.wait_until_succeeds("resolvectl domain eth1 | grep -w corp.example", timeout=30)
        leaks_are_seen()
        dns_before = dns()

    with subtest("le tunnel tient quand le réseau et le DNS sont relancés"):
        with NoLeak("restarts"):
            run("vpn on wg-maison")
            box.succeed(": > /tmp/leaks")
            works()
            for command in [
                "systemctl restart systemd-resolved.service",
                "systemctl restart NetworkManager.service",
                "nmcli connection down lan; sleep 2; nmcli connection up lan",
                "systemctl reload nftables.service",
            ]:
                pc.succeed(command, "sleep 3")
                works()

    with subtest("un domaine du réseau local passe aussi par le tunnel"):
        pc.wait_until_succeeds("getent ahostsv4 nas.corp.example | grep -w 192.0.2.99", timeout=20)

    with subtest("une route annoncée par la box n'est pas le réseau local"):
        pc.succeed("ip route show 10.0.0.0/8 | grep eth1")
        t.assertNotIn("10.0.0.0/8 accept", pc.succeed("nft list table inet loquet_barrier"))
        t.assertIn("192.168.1.0/24 accept", pc.succeed("nft list table inet loquet_barrier"))
        # Le membre l'emporte, même sur une adresse que la box dit avoir.
        pc.succeed(http("10.90.0.1"))

    with subtest("sans pare-feu, même le DNS ne passe pas à côté"):
        with NoLeak("firewall"):
            for _ in range(3):
                pc.succeed("systemctl restart nftables.service", "sleep 2")
            works()
            pc.succeed("systemctl stop nftables.service", "sleep 1")
            is_blocked()
            pc.fail("timeout 5 resolvectl query --cache=no fuite.test")
            pc.succeed("sleep 5", "systemctl start nftables.service")
            works()

    with subtest("une route vers un seul conteneur ne fait pas travailler loquetd sans fin"):
        pc.succeed(
            "ip netns add c",
            "ip link add ve-c type veth peer name host0 netns c",
            "ip link set ve-c up",
            "ip address add 10.233.1.1/32 dev ve-c",
            "ip route add 10.233.1.2/32 dev ve-c",
            "ip address add fd93::1/128 dev ve-c",
            "ip -6 route add fd93::2/128 dev ve-c",
            "ip -n c address add 10.233.1.2/32 dev host0",
            "ip -n c link set host0 up",
            "ip -n c route add 10.233.1.1 dev host0",
        )
        pc.wait_until_succeeds("ip route show table 27761 | grep 10.233.1.2", timeout=20)
        pc.wait_until_succeeds("ip -6 route show table 27761 | grep fd93::2", timeout=20)
        pc.succeed("ping -c1 -W2 10.233.1.2", "sleep 10")
        before = network_wakes()
        pc.succeed("sleep 30")
        # Le DHCP renouvelle parfois son adresse pendant ce temps.
        t.assertLessEqual(network_wakes() - before, 2)
        pc.succeed("ip netns delete c")
        works()

    with subtest("changer la config de Loquet ne laisse rien passer"):
        with NoLeak("switch"):
            pc.succeed(SWITCH.format("change"))
            # Le lien redémarre un peu après la fin de la commande.
            pc.wait_until_succeeds("ip link show wg-maison | grep 'mtu 1400'", timeout=60)
            works()

    with subtest("la coupure d'urgence n'attend pas un DNS bloqué"):
        run("vpn off")
        t.assertEqual(dns(), dns_before)
        pc.wait_until_succeeds(http("10.90.0.1"), timeout=30)
        pc.succeed("systemctl kill -s STOP systemd-resolved.service")
        pc.execute("(" + loquet("vpn on wg-maison") + ") >/tmp/on 2>&1 &")
        pc.succeed("sleep 1.5")
        pc.succeed("timeout 3 " + loquet("lockdown"))
        pc.fail(http("10.90.0.1"))
        t.assertTrue(status()["lockdown"])
        pc.succeed("systemctl kill -s CONT systemd-resolved.service")
        run("lockdown --lift", user="root")
        pc.wait_until_succeeds("test -s /tmp/on", timeout=30)
        works()
        pc.succeed(http("10.90.0.1"))

    with subtest("retirer Loquet rend Internet"):
        pc.succeed(SWITCH.format("sans-loquet"))
        pc.fail("nft list table inet loquet_barrier", "ip rule | grep 27761")
        pc.fail("ip route show table 27761 | grep .")
        exits_by(DIRECT, DIRECT6, timeout=60)
        pc.wait_until_succeeds("resolvectl query qui.test", timeout=30)
  '';
}
