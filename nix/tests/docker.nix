# Les ports publiés par Docker, vérifiés avec du vrai trafic : alice est dans un
# groupe permanent, bob dans un groupe limité.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) neighborAddress serverAddress wireguard;
  inherit (wireguard) addresses addresses6 keys;

  echo = import ./echo.nix;
  internetAddress = "203.0.113.1";

  containers = "172.30.0.0/24";
  containers6 = "fd91::/64";
  virtualMachine = "192.168.122.10";

  # Les réseaux de ce PC. Le serveur et les membres savent les joindre : si un
  # membre n'y arrive pas, c'est que ce PC l'a bloqué.
  privateNetworks = [
    containers
    containers6
    "192.168.122.0/24"
    "192.168.2.0/24"
  ];

  member = node: {
    imports = [
      node
      echo
    ];
    networking = {
      firewall.trustedInterfaces = [ "wg0" ];
      wireguard.interfaces.wg0.peers = lib.mkForce [
        {
          publicKey = keys.server.public;
          inherit (wireguard) endpoint;
          allowedIPs = [
            "10.90.0.0/24"
            "fd90::/64"
          ]
          ++ privateNetworks;
          persistentKeepalive = 5;
        }
      ];
    };
  };
in
{
  name = "loquet-docker";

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
        wireguard.interfaces.wg0.peers = lib.mkForce (
          map (name: {
            publicKey = keys.${name}.public;
            allowedIPs = [
              "${addresses.${name}}/32"
              "${addresses6.${name}}/128"
            ]
            ++ lib.optionals (name == "pc") privateNetworks;
          }) (builtins.attrNames addresses)
        );
        interfaces.lo.ipv4.addresses = [
          {
            address = internetAddress;
            prefixLength = 32;
          }
        ];
      };
    };

    neighbor = {
      imports = [
        network.nodes.neighbor
        echo
      ];
      networking.firewall.allowedTCPPorts = [ 80 ];
    };

    pc =
      { pkgs, ... }:
      let
        image = pkgs.dockerTools.buildImage {
          name = "web";
          tag = "test";
          copyToRoot = [
            pkgs.busybox
            pkgs.socat
            (pkgs.writeTextDir "www/index.html" "container")
            (pkgs.writeShellScriptBin "serve" ''
              socat TCP-LISTEN:3600,fork,reuseaddr SYSTEM:'while sleep 0.2; do echo x; done' &
              socat UDP6-LISTEN:5000,ipv6only=0,reuseaddr,fork EXEC:cat &
              exec httpd -f -p 80 -h /www
            '')
          ];
          config.Cmd = [ "serve" ];
        };
      in
      {
        imports = [
          network.nodes.pc
          echo
        ];
        environment.etc."web.tar.gz".source = image;
        networking = {
          defaultGateway = serverAddress;
          # Comme avec Tailscale : ce n'est pas à NixOS d'arrêter une adresse usurpée.
          firewall.checkReversePath = "loose";
        };
        virtualisation.docker.enable = true;
        # Avec nftables, Docker ne l'active pas de lui-même.
        boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;

        # Une machine sur un pont, comme en créent les hyperviseurs.
        systemd.services.virtual-machine = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          path = [ pkgs.iproute2 ];
          script = ''
            ip netns add vm
            ip link add virbr0 type bridge
            ip address add 192.168.122.1/24 dev virbr0
            ip link add vnet0 type veth peer name eth0 netns vm
            ip link set vnet0 master virbr0 up
            ip link set virbr0 up
            ip -n vm address add ${virtualMachine}/24 dev eth0
            ip -n vm link set eth0 up
            ip -n vm route add default via 192.168.122.1
            exec ip netns exec vm ${lib.getExe pkgs.busybox} httpd -f -p 80 -h ${pkgs.writeTextDir "index.html" "vm"}
          '';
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
            members.alice.devices.laptop.addresses = [
              addresses.alice
              addresses6.alice
            ];
            incoming = {
              tcp = [
                # Le port du conteneur : l'autoriser n'ouvre pas 8082, publié vers lui.
                80
                {
                  from = 8080;
                  to = 8081;
                }
                3602
                8083
                8090
              ];
              udp = [ 5005 ];
            };
          };
        };
        # Le même lien, à importer.
        environment.etc."box.conf".text = ''
          [Interface]
          PrivateKey = ${keys.pc.private}
          Address = ${addresses.pc}/24

          [Peer]
          PublicKey = ${keys.server.public}
          Endpoint = ${wireguard.endpoint}
          AllowedIPs = 0.0.0.0/0
        '';
        environment.etc."wg-friends.key" = {
          text = keys.pc.private;
          mode = "0400";
        };

        specialisation = {
          nftables-backend.configuration.virtualisation.docker = {
            daemon.settings.firewall-backend = "nftables";
            extraPackages = [ pkgs.nftables ];
          };
          filter-forward.configuration.networking.firewall.filterForward = true;
        };
      };
  };

  testScript = ''
    PC, PC6 = "${addresses.pc}", "[${addresses6.pc}]"
    ALICE, BOB = "${addresses.alice}", "${addresses.bob}"
    CONTAINER, CONTAINER6 = "172.30.0.10", "[fd91::10]"
    VM, NEIGHBOR = "${virtualMachine}", "${neighborAddress}"
    PRIVATE = [CONTAINER, CONTAINER6, VM, NEIGHBOR]
    SWITCH = "/run/booted-system/specialisation/{}/bin/switch-to-configuration test"

    def run(*commands, user="owner"):
        for args in commands:
            pc.succeed(f"su {user} -c 'loquet {args} 2>&1'")

    def http(host, port=80):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def udp(host, port):
        return f"echo hello | socat -t2 - UDP:{host}:{port} | grep hello"

    def start_drip(machine, port=3601):
        """Une connexion qui reçoit des données sans arrêt, d'un conteneur par défaut."""
        machine.execute("pkill socat; rm -f /tmp/drip")
        machine.execute(f"socat -u TCP:{PC}:{port} CREATE:/tmp/drip >/dev/null 2>&1 &")
        machine.wait_until_succeeds("test -s /tmp/drip", timeout=30)
        t.assertTrue(drip_moves(machine))

    def drip_moves(machine):
        size = "stat -c %s /tmp/drip"
        before = machine.succeed(size)
        machine.succeed("sleep 3")
        return machine.succeed(size) != before

    def wait_for_docker():
        for port in [8081, 8082, 8083]:
            pc.wait_until_succeeds(http("localhost", port), timeout=120)

    def all_fail(machine, *commands):
        """À la fois, car chaque essai bloqué attend son délai."""
        attempts = "".join(f"({command}) >/dev/null 2>&1 && echo 'joint : {name}' &\n"
                           for name, command in enumerate(commands))
        t.assertEqual(machine.succeed(attempts + "wait"), "", commands)

    def ports_are_filtered():
        for host in [PC, PC6]:
            for port in [8081, 8083]:
                alice.wait_until_succeeds(http(host, port), timeout=60)
            # Le serveur du conteneur rouvre son port après chaque message.
            alice.wait_until_succeeds(udp(host, 5005), timeout=30)
        all_fail(
            alice,
            *[http(host, 8082) for host in [PC, PC6]],
            *[udp(host, 5006) for host in [PC, PC6]],
            *[http(host) for host in PRIVATE],
            *[f"ping -c1 -W2 {host.strip('[]')}" for host in PRIVATE],
        )
        all_fail(bob, *[http(host, 8081) for host in [PC, PC6]])

    def containers_reach_internet():
        for container in ["web", "proxied"]:
            wget = f"docker exec {container} wget -T 3 -qO- http://"
            t.assertEqual(pc.succeed(wget + "${internetAddress}/"), "192.168.1.20")
            pc.succeed(wget + f"{NEIGHBOR}/")
            # Mais pas les membres : le sortant permis est celui de ce PC.
            pc.fail(wget + f"{ALICE}/")
        pc.succeed(http(ALICE))

    without_loquet = "nft flush chain inet loquet forward"

    start_all()
    for machine in [server, alice, bob, neighbor, pc]:
        machine.wait_for_unit("multi-user.target")

    pc.succeed(
        "docker load < /etc/web.tar.gz",
        # `nat-unprotected` : Docker laisse joindre ces conteneurs par leur adresse
        # interne. Seul Loquet les protège.
        "docker network create --ipv6 --subnet ${containers} --subnet ${containers6}"
        " -o com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected"
        " -o com.docker.network.bridge.gateway_mode_ipv6=nat-unprotected open",
        "docker run -d --init --restart always --name web --network open --ip 172.30.0.10 --ip6 fd91::10"
        " -p 8081:80 -p 8082:80 -p 3601:3600 -p 3602:3600 -p 5005:5000/udp -p 5006:5000/udp web:test",
        # Ce réseau n'a pas d'IPv6 : Docker la relaie par un programme de ce PC.
        "docker run -d --init --restart always --name proxied -p 8083:80 web:test",
    )
    wait_for_docker()
    for host in PRIVATE:
        pc.wait_until_succeeds(http(host), timeout=30)

    with subtest("l'autorisation porte sur le port publié, le reste est injoignable"):
        ports_are_filtered()

    with subtest("les conteneurs gardent leur accès à Internet"):
        containers_reach_internet()

    with subtest("une redirection vers le réseau local est bloquée, même sur un port autorisé"):
        pc.succeed(
            "nft add table ip owner",
            "nft 'add chain ip owner to_lan { type nat hook prerouting priority -110; }'",
            f"nft add rule ip owner to_lan tcp dport 8090 dnat to {NEIGHBOR}:80",
        )
        pc.succeed(without_loquet)
        alice.wait_until_succeeds(http(PC, 8090), timeout=10)
        pc.succeed("systemctl reload nftables")
        alice.fail(http(PC, 8090))

    with subtest("une adresse de membre usurpée sur le réseau local ne lui fait rien envoyer"):
        neighbor.succeed(f"ip address add {ALICE}/32 dev lo")
        alice.execute("socat -u UDP-RECV:7777 CREATE:/tmp/spoofed >/dev/null 2>&1 &")
        spoof = f"echo hello | socat -t1 - UDP:{PC}:5005,bind={ALICE}:7777"
        neighbor.succeed(spoof)
        alice.fail("grep hello /tmp/spoofed")
        pc.succeed(without_loquet)
        neighbor.succeed(spoof)
        alice.succeed("grep hello /tmp/spoofed")
        pc.succeed("systemctl reload nftables")
        neighbor.succeed(f"ip address del {ALICE}/32 dev lo")

    with subtest("un groupe limité s'ouvre et se ferme, connexion en cours comprise"):
        run(
            "group add jeux",
            "member add jeux bob",
            f"device add bob portable {BOB}",
            "permission add jeux in tcp 3600",
            "permission add jeux in tcp 8082",
            "permission add jeux in tcp 3601",
            user="root",
        )
        bob.fail(http(PC, 8082))
        run("open jeux")
        bob.wait_until_succeeds(http(PC, 8082), timeout=30)
        bob.fail(http(PC, 8081))
        alice.fail(http(PC, 8082))
        # 3600 est un service de ce PC, 3601 celui d'un conteneur. Fermer retire la
        # route du membre : rien ne doit partir par la passerelle, qui le connaît.
        for port in [3600, 3601]:
            run("open jeux")
            start_drip(bob, port)
            run("close jeux")
            t.assertFalse(drip_moves(bob), port)
        bob.fail(http(PC, 8082))

    with subtest("retirer une autorisation coupe la connexion en cours"):
        run("open jeux")
        start_drip(bob)
        run("permission remove jeux in tcp 3601")
        t.assertFalse(drip_moves(bob))
        bob.succeed(http(PC, 8082))
        run("permission add jeux in tcp 3601", "close jeux")

    with subtest("un groupe permanent fermé le reste après un rechargement du pare-feu"):
        run("close friends")
        alice.fail(http(PC, 8081))
        pc.succeed("systemctl reload nftables")
        alice.fail(http(PC, 8081))
        run("open friends")
        ports_are_filtered()

    with subtest("l'expiration a lieu sans loquetd, connexion en cours comprise"):
        run("open jeux --for 30s")
        pc.succeed(
            "systemctl stop loquetd.socket loquetd.service",
            "systemctl reload nftables",
        )
        start_drip(bob)
        pc.sleep(30)
        t.assertFalse(drip_moves(bob))
        bob.fail(http(PC, 8082))
        pc.succeed("systemctl start loquetd.socket")

    with subtest("la coupure d'urgence coupe aussi les ports publiés"):
        def nothing_passes():
            all_fail(alice, *[http(host, port) for host in [PC, PC6] for port in [8081, 8083]],
                     *[udp(host, 5005) for host in [PC, PC6]])
            all_fail(bob, http(PC, 8082), http(PC, 3600))

        run("open jeux --until-reboot")
        start_drip(bob)
        # Celle d'un groupe permanent, qu'aucune fermeture ne coupe.
        start_drip(alice, 3602)
        run("lockdown")
        t.assertFalse(drip_moves(alice))
        t.assertFalse(drip_moves(bob))
        nothing_passes()
        pc.succeed("systemctl reload nftables", "sleep 3")
        t.assertFalse(drip_moves(alice))
        t.assertFalse(drip_moves(bob))
        nothing_passes()
        pc.succeed("systemctl restart docker")
        wait_for_docker()
        nothing_passes()
        # Seul le groupe permanent revient.
        run("lockdown --lift", user="root")
        ports_are_filtered()
        all_fail(bob, http(PC, 8082))
        run("open jeux")
        bob.wait_until_succeeds(http(PC, 8082), timeout=30)
        run("close jeux")

    with subtest("l'ordre de démarrage de Docker et du pare-feu ne change rien"):
        stop = "systemctl stop docker.socket docker nftables"
        for commands in [
            ["systemctl reload nftables"],
            ["systemctl restart nftables"],
            ["systemctl restart docker"],
            [stop, "systemctl start docker", "systemctl start nftables"],
            [stop, "systemctl start nftables", "systemctl start docker"],
        ]:
            pc.succeed(*commands)
            wait_for_docker()
            ports_are_filtered()
            containers_reach_internet()

    with subtest("après un redémarrage, rien ne change"):
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        wait_for_docker()
        ports_are_filtered()
        containers_reach_internet()

    with subtest("le pare-feu de NixOS peut aussi filtrer ce que ce PC transmet"):
        pc.succeed(SWITCH.format("filter-forward"))
        wait_for_docker()
        ports_are_filtered()

    with subtest("Docker peut écrire ses règles avec nftables"):
        pc.succeed(
            "systemctl stop docker.socket docker nftables",
            "nft flush ruleset",
            "systemctl start nftables",
            SWITCH.format("nftables-backend"),
            "systemctl start docker",
            "docker info -f '{{.FirewallBackend.Driver}}' | grep nftables",
        )
        wait_for_docker()
        ports_are_filtered()
        containers_reach_internet()

    with subtest("sans Loquet, un membre joindrait tout ce qui est bloqué plus haut"):
        pc.succeed(without_loquet)
        for host in PRIVATE:
            alice.wait_until_succeeds(http(host), timeout=10)
        alice.succeed(http(PC, 8082))
        pc.succeed("systemctl reload nftables")
        ports_are_filtered()

    with subtest("un lien importé suit les mêmes règles"):
        pc.succeed("systemctl stop loquet-link-wg-friends")
        run("import /etc/box.conf", "group link jeux lq-box", "open jeux")
        bob.wait_until_succeeds(http(PC, 8082), timeout=60)
        all_fail(bob, http(PC, 8081), http(CONTAINER), http(VM), http(NEIGHBOR))
        start_drip(bob)
        run("close jeux")
        t.assertFalse(drip_moves(bob))
  '';
}
