# Un petit Internet, commun aux tests du tunnel complet :
#
#   pc ── réseau local (VLAN 1) ── box ── Internet (VLAN 2) ── web
#                                                 ├── maison
#                                                 └── bureau
#
# `maison` et `bureau` sont des serveurs WireGuard qui donnent accès à Internet. Le premier
# a l'IPv6, pas le second. `web` répond avec l'adresse de qui le joint : on voit ainsi par où
# le trafic est sorti. Chaque serveur DNS donne une réponse différente au même nom.
#
# En direct, tout marche aussi, en IPv4 et en IPv6 : un blocage ne vient donc pas d'ici.
#
# Clés sans valeur, réservées à ces tests.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  keys = {
    inherit (network.wireguard.keys) pc;
    maison = network.wireguard.keys.server;
    bureau = network.wireguard.keys.alice;
    pair = network.wireguard.keys.bob;
    box = {
      private = "MDzHr5KEkpEOU9O7g+M8lI0zmoRNPnnzGr2PB/umLmE=";
      public = "zxGYYyHIAdt1tytixVpV4OLLi18FTK4b4xUo7volunA=";
    };
  };

  port = 51820;
  addresses = {
    pc = "192.168.1.20";
    pc6 = "2001:db8:1::20";
    box = "192.168.1.1";
    box6 = "2001:db8:1::1";
    boxOutside = "203.0.113.1";
    boxOutside6 = "2001:db8:ff::1";
    maison = "203.0.113.10";
    maison6 = "2001:db8:ff::10";
    bureau = "203.0.113.20";
    bureau6 = "2001:db8:ff::20";
    web = "203.0.113.80";
    web6 = "2001:db8:ff::80";
  };

  # Ce que répond chaque serveur DNS pour `qui.test`.
  answers = {
    box = "192.0.2.1";
    maison = "192.0.2.10";
    bureau = "192.0.2.20";
  };

  # `mkForce` écarte les adresses que le cadre de test ajoute de lui-même.
  static = ipv4: ipv6: {
    ipv4.addresses = lib.mkForce [
      {
        address = ipv4;
        prefixLength = 24;
      }
    ];
    ipv6.addresses = lib.mkForce [
      {
        address = ipv6;
        prefixLength = 64;
      }
    ];
  };

  dns = answer: {
    services.dnsmasq = {
      enable = true;
      resolveLocalQueries = false;
      settings = {
        no-resolv = true;
        no-hosts = true;
        local-ttl = 0;
        bind-dynamic = true;
        address = [
          "/qui.test/${answer}"
          "/maison.test/${addresses.maison}"
        ];
      };
    };
  };

  router = {
    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 1;
      "net.ipv6.conf.all.forwarding" = 1;
    };
    networking = {
      useDHCP = false;
      extraHosts = lib.mkForce "";
      firewall.enable = false;
      nftables.enable = true;
    };
  };

  # Tout ce qui vient du tunnel sort avec l'adresse du serveur.
  exit = name: ranges: {
    imports = [
      router
      (dns answers.${name})
      ./echo.nix
    ];
    virtualisation.vlans = [ 2 ];
    networking = {
      primaryIPAddress = lib.mkForce addresses.${name};
      interfaces.eth1 = lib.recursiveUpdate (static addresses.${name} addresses."${name}6") {
        ipv6.routes = [
          {
            address = "2001:db8:1::";
            prefixLength = 64;
            via = addresses.boxOutside6;
          }
        ];
      };
      nftables.tables.exit = {
        family = "inet";
        content = ''
          chain postrouting {
            type nat hook postrouting priority srcnat;
            iifname "wg0" oifname "eth1" masquerade
          }
        '';
      };
      wireguard.interfaces.wg0 = {
        listenPort = port;
        privateKey = keys.${name}.private;
        ips = ranges;
        peers = [
          {
            publicKey = keys.pc.public;
            allowedIPs =
              if name == "maison" then
                [
                  "10.90.0.2/32"
                  "fd90::2/128"
                ]
              else
                [ "10.91.0.2/32" ];
          }
        ];
      };
    };
  };
in
{
  inherit
    addresses
    answers
    keys
    port
    static
    ;

  nodes = {
    box = { pkgs, ... }: {
      imports = [
        router
        (dns answers.box)
        ./echo.nix
      ];
      virtualisation.vlans = [
        1
        2
      ];
      environment.systemPackages = [ pkgs.tcpdump ];
      networking = {
        primaryIPAddress = lib.mkForce addresses.box;
        interfaces.eth1 = static addresses.box addresses.box6;
        interfaces.eth2 = static addresses.boxOutside addresses.boxOutside6;
        nftables.tables.box = {
          family = "ip";
          content = ''
            chain postrouting {
              type nat hook postrouting priority srcnat;
              iifname "eth1" oifname "eth2" masquerade
            }
          '';
        };
      };
    };

    maison = exit "maison" [
      "10.90.0.1/24"
      "fd90::1/64"
    ];
    bureau = exit "bureau" [ "10.91.0.1/24" ];

    web = {
      imports = [
        router
        ./echo.nix
      ];
      virtualisation.vlans = [ 2 ];
      networking = {
        primaryIPAddress = lib.mkForce addresses.web;
        interfaces.eth1 = lib.recursiveUpdate (static addresses.web addresses.web6) {
          ipv6.routes = [
            {
              address = "2001:db8:1::";
              prefixLength = 64;
              via = addresses.boxOutside6;
            }
          ];
        };
      };
    };

    pc =
      { pkgs, ... }:
      {
        imports = [
          loquetModule
          ./echo.nix
        ];
        virtualisation.vlans = [ 1 ];
        networking = {
          useDHCP = false;
          primaryIPAddress = lib.mkForce addresses.pc;
          extraHosts = lib.mkForce "";
          interfaces.eth1 = static addresses.pc addresses.pc6;
          defaultGateway = addresses.box;
          defaultGateway6 = addresses.box6;
          nameservers = [ addresses.box ];
        };
        i18n.defaultLocale = "fr_FR.UTF-8";
        environment.systemPackages = [
          pkgs.wireguard-tools
          pkgs.dnsutils
        ];
        services.loquet = {
          enable = true;
          users = [ "owner" ];
        };
        users.users.owner.isNormalUser = true;
        environment.etc."wireguard.key" = {
          text = keys.pc.private;
          mode = "0400";
        };
      };
  };

  # Au début du script de test.
  helpers = ''
    import json

    WEB, WEB6 = "${addresses.web}", "[${addresses.web6}]"
    DIRECT, DIRECT6 = "${addresses.boxOutside}", "${addresses.pc6}"
    MAISON, MAISON6 = "${addresses.maison}", "${addresses.maison6}"
    BUREAU = "${addresses.bureau}"
    BOX = "${addresses.box}"
    ANSWERS = {"box": "${answers.box}", "maison": "${answers.maison}", "bureau": "${answers.bureau}"}

    # Tout ce que ce PC envoie sur le réseau local, sauf le trafic chiffré, ce que le réseau
    # local a le droit de recevoir, et les voisins en IPv6.
    LEAKS = (
        "ether src {mac} and ("
        "port 53 or port 853"
        " or (ip and not dst net 192.168.1.0/24 and not dst net 224.0.0.0/4 and not dst host 255.255.255.255"
        " and not (udp and dst port ${toString port}))"
        " or (ip6 and not dst net fe80::/10 and not dst net ff00::/8))"
    )

    def loquet(args, user="owner"):
        return f"su {user} -c 'cd /tmp; LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="owner"):
        for args in commands:
            output = pc.succeed(loquet(args, user))
        return output

    def refused(args, explanation):
        status, output = pc.execute(loquet(args))
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)

    def status():
        return json.loads(run("status --json"))

    def tunnel():
        return status().get("full_tunnel")

    def tunnel_is(link, state, timeout=60):
        pc.wait_until_succeeds(
            loquet("status --json") + f" | grep -F '\"full_tunnel\":{{\"link\":\"{link}\",\"state\":\"{state}\"'",
            timeout=timeout,
        )

    def http(host, port=80, options=""):
        return f"curl -sf --noproxy '*' -m 3 {options} http://{host}:{port}/"

    def exits_by(address, address6=None, timeout=20):
        """Par où sort le trafic Internet. Sans deuxième adresse, l'IPv6 est bloquée."""
        pc.wait_until_succeeds(http(WEB) + f" | grep -x {address}", timeout=timeout)
        if address6:
            pc.wait_until_succeeds(http(WEB6) + f" | grep -x {address6}", timeout=timeout)
        else:
            pc.fail(http(WEB6))

    def is_blocked(*machines):
        for host in [WEB, WEB6]:
            pc.fail(http(host))

    def dns_answers(server, timeout=20):
        """Par le DNS du système, comme tout programme."""
        pc.wait_until_succeeds(f"getent ahostsv4 qui.test | grep -w {ANSWERS[server]}", timeout=timeout)

    def receives(address, port=3600):
        return (
            f"rm -f /tmp/received; timeout 3 socat -u TCP:{address}:{port} CREATE:/tmp/received || true;"
            " test -s /tmp/received"
        )

    def start_drip(machine, address, name, port=3600):
        """Une connexion qui reçoit des données sans arrêt."""
        file = f"/tmp/drip-{name}"
        machine.execute(f"socat -u TCP:{address}:{port} CREATE:{file} >/dev/null 2>&1 &")
        machine.wait_until_succeeds(f"test -s {file}", timeout=30)

    def grows(machine, name, timeout=30):
        file = f"/tmp/drip-{name}"
        machine.succeed("sleep 1")
        size = machine.succeed(f"stat -c %s {file}").strip()
        machine.wait_until_succeeds(f"test $(stat -c %s {file}) -gt {size}", timeout=timeout)

    class NoLeak:
        """Rien ne passe à côté, vu de la box, pendant que ce PC essaie sans arrêt."""

        count = 0

        def __init__(self, what, attempts=()):
            self.what = what
            NoLeak.count += 1
            self.unit = f"leaks-{NoLeak.count}"
            self.attempts = [
                f"curl -s -m 1 http://{WEB}/",
                f"curl -s -m 1 http://{WEB6}/",
                f"ping -c1 -W1 {WEB}",
                f"ping -c1 -W1 {WEB6.strip('[]')}",
                f"echo x | socat - UDP:{WEB}:5000",
                "getent ahosts essai-$RANDOM.test",
                f"dig +tries=1 +time=1 @{BOX} qui.test",
                f"dig +tries=1 +time=1 @{WEB} qui.test",
                f"curl -s -m 1 --interface eth1 http://{WEB}/",
                *attempts,
            ]

        def __enter__(self):
            mac = pc.succeed("cat /sys/class/net/eth1/address").strip()
            box.succeed("rm -f /tmp/leaks")
            box.succeed(
                f"systemd-run -u {self.unit} -E PATH=/run/current-system/sw/bin"
                f" sh -c 'exec tcpdump -lnni eth1 \"{LEAKS.format(mac=mac)}\" >> /tmp/leaks'"
            )
            box.wait_until_succeeds(f"journalctl -u {self.unit} | grep 'listening on eth1'", timeout=20)
            loops = "".join(
                f"(while test -e /tmp/trying; do {attempt}; sleep 0.2; done) >/dev/null 2>&1 &\n"
                for attempt in self.attempts
            )
            pc.succeed("touch /tmp/trying")
            pc.execute(loops)
            return self

        def seen(self):
            pc.succeed("sleep 2; rm -f /tmp/trying; sleep 2")
            box.succeed(f"systemctl stop {self.unit}")
            # Vider ce fichier a pu couper une ligne.
            return box.succeed("cat /tmp/leaks").strip()

        def __exit__(self, *failure):
            seen = self.seen()
            if not failure[0]:
                t.assertEqual(seen, "", self.what)

    def leaks_are_seen():
        """Preuve que la recherche voit ce qui passe à côté."""
        leaks = NoLeak("en direct").__enter__().seen()
        for sign in [f"> {WEB}.80", f"> {WEB6.strip('[]')}.80", f"> {BOX}.53", "ICMP6"]:
            t.assertIn(sign, leaks)
  '';
}
