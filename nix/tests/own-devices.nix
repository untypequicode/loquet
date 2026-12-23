# Mes PC, vérifié avec du vrai trafic par Tailscale : laptop est du même compte que
# le PC, friend est d'un autre compte. headscale remplace le serveur de Tailscale.
#
# headscale ne sait pas partager un appareil entre deux comptes : ce cas est joué
# par un autre compte du même serveur, que le PC voit de la même façon.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) serverAddress wireguard;

  echo = import ./echo.nix;

  # Un certificat de test : la clé n'a aucune valeur.
  certificate =
    pkgs:
    pkgs.runCommand "test-certificate" { nativeBuildInputs = [ pkgs.openssl ]; } ''
      mkdir $out
      openssl req -x509 -newkey rsa:2048 -sha256 -days 36500 -nodes \
        -subj /CN=headscale -addext subjectAltName=DNS:headscale \
        -out $out/cert.pem -keyout $out/key.pem
    '';

  onTailscale = { pkgs, ... }: {
    imports = [ echo ];
    services.tailscale.enable = true;
    networking.hosts.${serverAddress} = [ "headscale" ];
    security.pki.certificateFiles = [ "${certificate pkgs}/cert.pem" ];
  };

  # Sans Loquet, tout y entre : un échec vient donc du PC.
  open = node: {
    imports = [
      node
      onTailscale
    ];
    networking.firewall.trustedInterfaces = [
      "eth1"
      "tailscale0"
    ];
  };
in
{
  name = "loquet-own-devices";

  nodes = {
    server = { pkgs, ... }: {
      imports = [ network.nodes.server ];
      services.headscale = {
        enable = true;
        settings = {
          server_url = "https://headscale";
          derp = {
            server = {
              enabled = true;
              region_id = 999;
              stun_listen_addr = "0.0.0.0:3478";
            };
            urls = [ ];
          };
          dns = {
            base_domain = "tailnet";
            override_local_dns = false;
          };
        };
      };
      services.nginx = {
        enable = true;
        virtualHosts.headscale = {
          onlySSL = true;
          sslCertificate = "${certificate pkgs}/cert.pem";
          sslCertificateKey = "${certificate pkgs}/key.pem";
          locations."/" = {
            proxyPass = "http://127.0.0.1:8080";
            proxyWebsockets = true;
          };
        };
      };
      networking.firewall = {
        allowedTCPPorts = [ 443 ];
        allowedUDPPorts = [ 3478 ];
      };
    };

    laptop = open network.nodes.alice;
    friend = open network.nodes.bob;

    pc = { pkgs, ... }: {
      virtualisation.docker.enable = true;
      # Avec nftables, Docker ne l'active pas de lui-même.
      boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;
      environment.etc."web.tar.gz".source = pkgs.dockerTools.buildImage {
        name = "web";
        tag = "test";
        copyToRoot = [
          pkgs.busybox
          pkgs.socat
          (pkgs.writeTextDir "www/index.html" "container")
          (pkgs.writeShellScriptBin "serve" ''
            socat TCP-LISTEN:3600,fork,reuseaddr SYSTEM:'while sleep 0.2; do echo x; done' &
            exec httpd -f -p 80 -h /www
          '')
        ];
        config.Cmd = [ "serve" ];
      };
      imports = [
        network.nodes.pc
        onTailscale
      ];
      environment.systemPackages = [ pkgs.dig ];
      # Sans DNS habituel, Tailscale ne prend pas en charge ses noms.
      networking.nameservers = [ serverAddress ];
      # Des règles qui ouvriraient Tailscale à tous sans Loquet.
      services.tailscale.openFirewall = true;
      networking.firewall.interfaces = lib.genAttrs [ "eth1" "tailscale0" ] (_: {
        allowedTCPPorts = [ 80 ];
      });
      services.loquet.links.wg-friends = {
        addresses = [ wireguard.addresses.pc ];
        # Une clé de test : un vrai secret n'irait pas dans le Nix store.
        privateKeyFile = "/etc/wg-friends.key";
        server = {
          publicKey = wireguard.keys.server.public;
          inherit (wireguard) endpoint;
        };
      };
      # laptop y est aussi : ce groupe est coupé en urgence, pas Mes PC.
      services.loquet.groups.friends = {
        link = "wg-friends";
        members.alice.devices.laptop.addresses = [ wireguard.addresses.alice ];
        incoming.tcp = [ 80 ];
      };
      environment.etc."wg-friends.key" = {
        text = wireguard.keys.pc.private;
        mode = "0400";
      };
      # Pour vérifier ce que donne la seule liste conservée.
      systemd.services.loquet-own-devices.unitConfig.ConditionPathExists = "!/var/lib/not-followed";
    };
  };

  testScript = ''
    import json

    def http(host, port=80):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def udp(host, port):
        return f"echo hello | socat -t2 - UDP:{host}:{port} | grep hello"

    def status(args="", env="LANG=fr_FR.UTF-8"):
        return pc.succeed(f"su owner -c '{env} loquet status {args} 2>&1'")

    def own_devices():
        return {d["name"]: d["addresses"] for d in json.loads(status("--json"))["own_devices"]}

    def resolve(name):
        return pc.succeed(f"getent ahostsv4 {name}").split()[0]

    def problem(device):
        [name] = [n for n in json.loads(status("--json"))["names"] if n["device"] == device]
        return name["problem"]

    def headscale(args):
        return json.loads(server.succeed(f"headscale {args} -o json"))

    def join(machine, account):
        machine.succeed(
            "tailscale up --login-server https://headscale --timeout 60s --force-reauth"
            f" --auth-key {keys[account]}",
            timeout=90,
        )
        found = machine.succeed("tailscale ip").split()
        t.assertEqual(len(found), 2)
        return found[0], f"[{found[1]}]"

    def remove(name):
        """Retire l'appareil du compte, sans que sa machine y soit pour rien."""
        [node] = [n["id"] for n in headscale("nodes list") if n["given_name"] == name]
        server.succeed(f"headscale nodes delete -i {node} --force")

    def forget_identity(machine):
        """La machine revient comme un appareil neuf."""
        machine.succeed(
            "systemctl stop tailscaled.service",
            "rm -rf /var/lib/tailscale/*",
            "systemctl start tailscaled.service",
        )

    def bare(address):
        return address.strip("[]")

    def tunnel_works(source, target):
        """Le tunnel marche : ce qui ne passe pas est donc bloqué par le pare-feu."""
        # `--tsmp` : par le tunnel chiffré. Sans lui, seul le chemin est essayé, et il répond
        # avant que les deux machines aient refait leurs clés après un redémarrage.
        source.wait_until_succeeds(f"tailscale ping --tsmp -c 3 --timeout 3s {bare(target)}", timeout=60)

    def reaches(source, address):
        for port in [80, 3500, 8080]:
            source.succeed(http(address, port))
        source.succeed(udp(address, 5000), f"ping -c1 -W3 {bare(address)}")

    def blocked(source, address):
        for port in [80, 3500, 8080]:
            source.fail(http(address, port))
        source.fail(udp(address, 5000))
        source.fail(f"ping -c1 -W3 {bare(address)}")

    def start_drip(machine, address, port=3600):
        """Une connexion qui reçoit des données sans arrêt."""
        file = f"/tmp/drip-{port}"
        machine.execute(f"rm -f {file}")
        machine.execute(f"socat -u TCP:{address}:{port} CREATE:{file} >/dev/null 2>&1 &")
        machine.wait_until_succeeds(f"test -s {file}", timeout=30)

    def drip_moves(machine, port=3600):
        size = f"stat -c %s /tmp/drip-{port}"
        before = machine.succeed(f"sleep 1; {size}")
        return machine.succeed(f"sleep 3; {size}") != before

    def published_port_is_ours():
        """Celui d'un conteneur : 8090 mène à son port 80."""
        for address in PC:
            laptop.wait_until_succeeds(http(address, 8090), timeout=60)
            friend.fail(http(address, 8090))

    start_all()
    server.wait_for_unit("headscale.service")
    server.wait_for_open_port(443)
    for machine in [laptop, friend, pc]:
        machine.wait_for_unit("tailscaled.service")

    keys = {}
    for account in ["owner", "other"]:
        user = headscale(f"users create {account}")["id"]
        keys[account] = headscale(f"preauthkeys create -u {user} --reusable --expiration 24h")["key"]

    with subtest("sans autre appareil, Mes PC est vide"):
        PC = join(pc, "owner")
        t.assertIn("Mes PC (toujours ouvert)\n  aucun appareil", status())

    FRIEND = join(friend, "other")
    LAPTOP = join(laptop, "owner")

    with subtest("un appareil du compte joint tous les ports, dans les deux sens"):
        for address in PC:
            laptop.wait_until_succeeds(http(address), timeout=60)
            reaches(laptop, address)
        for address in LAPTOP:
            reaches(pc, address)

    with subtest("l'appareil d'un autre compte reste bloqué, dans les deux sens"):
        for address in FRIEND:
            tunnel_works(pc, address)
            blocked(pc, address)
            # Preuve que le PC est seul en cause.
            laptop.wait_until_succeeds(http(address), timeout=60)
        for address in PC:
            tunnel_works(friend, address)
            blocked(friend, address)

    with subtest("status liste Mes PC"):
        t.assertEqual(own_devices(), {"laptop": [bare(address) for address in LAPTOP]})
        t.assertIn(
            "Mes PC (toujours ouvert)\n"
            f"  laptop ({', '.join(bare(address) for address in LAPTOP)})\n\n"
            "friends (permanent)\n",
            status(),
        )
        t.assertIn("Own devices (always open)\n", status(env="LANG=en_US.UTF-8"))

    with subtest("un port publié par Docker est ouvert à Mes PC, et à personne d'autre"):
        pc.succeed(
            "docker load < /etc/web.tar.gz",
            # `nat-unprotected` : Docker laisse joindre le conteneur par son adresse.
            "docker network create --ipv6 --subnet 172.30.0.0/24 --subnet fd91::/64"
            " -o com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected"
            " -o com.docker.network.bridge.gateway_mode_ipv6=nat-unprotected open",
            "docker run -d --init --restart always --name web --network open --ip 172.30.0.10"
            " -p 8090:80 -p 3601:3600 web:test",
        )
        published_port_is_ours()

    with subtest("le reste n'est pas transmis, même à Mes PC"):
        [node] = [n["id"] for n in headscale("nodes list") if n["given_name"] == "pc"]
        pc.succeed("tailscale set --advertise-routes 172.30.0.0/24")
        server.succeed(f"headscale nodes approve-routes -i {node} -r 172.30.0.0/24")
        laptop.succeed("tailscale set --accept-routes")
        laptop.wait_until_succeeds("ip route show table 52 | grep 172.30.0.0/24", timeout=60)
        laptop.fail(http("172.30.0.10"))
        # Le conteneur ne peut que répondre.
        pc.fail(f"docker exec web wget -T 3 -qO- http://{LAPTOP[0]}/")
        # Sans Loquet, les deux passent.
        pc.succeed("nft flush chain inet loquet forward")
        laptop.wait_until_succeeds(http("172.30.0.10"), timeout=30)
        pc.succeed(f"docker exec web wget -T 3 -qO- http://{LAPTOP[0]}/")
        pc.succeed("systemctl reload nftables.service", "tailscale set --advertise-routes=")
        laptop.succeed("tailscale set --accept-routes=false")

    with subtest("les noms de Tailscale marchent encore"):
        for server_address in ["100.100.100.100", "fd7a:115c:a1e0::53"]:
            answer = pc.succeed(f"dig +short +time=3 @{server_address} laptop.tailnet A")
            t.assertEqual(answer.strip(), LAPTOP[0])

    with subtest("Tailscale nomme Mes PC, et aucun membre ne prend ces noms"):
        # L'appareil d'alice s'appelle aussi « laptop » : ce nom reste à Mes PC.
        t.assertEqual(resolve("laptop"), LAPTOP[0])
        t.assertEqual(problem("laptop"), {"taken": ["laptop", "own_device"]})
        pc.succeed("loquet group add amis")
        output = pc.fail("LANG=fr_FR.UTF-8 loquet member add amis Laptop 2>&1")
        t.assertIn("déjà un appareil de Mes PC", output)
        # Plus loin, « friend » rejoint le compte.
        pc.succeed("loquet member add amis bob", "loquet device add bob friend 10.90.0.4")
        t.assertEqual(resolve("friend"), "10.90.0.4")

    with subtest("le service qui suit la liste est au repos"):
        pid = pc.succeed("systemctl show -P MainPID loquet-own-devices.service").strip()
        memory = pc.succeed(f"grep -E '^(Rss|Pss|Private_Dirty):' /proc/{pid}/smaps_rollup")
        ticks = "awk '{print $14 + $15}' " + f"/proc/{pid}/stat"
        before = int(pc.succeed(ticks))
        pc.sleep(30)
        spent = int(pc.succeed(ticks)) - before
        print("MESURE Mes PC :", " ".join(memory.split()), f"{spent} centièmes de s en 30 s")
        t.assertLessEqual(spent, 2)

    with subtest("sans nouvelles de tailscaled, la dernière liste reste"):
        pc.succeed(
            "mv /run/tailscale/tailscaled.sock /run/tailscale/away",
            "systemctl restart loquet-own-devices.service",
        )
        pc.sleep(3)
        reaches(laptop, PC[0])
        blocked(friend, PC[0])
        t.assertEqual(list(own_devices()), ["laptop"])
        pc.succeed("mv /run/tailscale/away /run/tailscale/tailscaled.sock")
        pc.wait_until_succeeds("systemctl is-active loquet-own-devices.service", timeout=30)

    with subtest("recharger le pare-feu ne change rien"):
        pc.succeed("systemctl reload nftables.service")
        for address in PC:
            reaches(laptop, address)
            blocked(friend, address)

    with subtest("les routes de Tailscale ne dérangent pas le réseau local"):
        [node] = [n["id"] for n in headscale("nodes list") if n["given_name"] == "laptop"]
        laptop.succeed("tailscale set --advertise-routes 10.77.0.0/24 --advertise-exit-node")
        server.succeed(f"headscale nodes approve-routes -i {node} -r 10.77.0.0/24,0.0.0.0/0,::/0")
        pc.wait_until_succeeds(
            "tailscale set --accept-routes --exit-node laptop --exit-node-allow-lan-access",
            timeout=60,
        )
        pc.wait_until_succeeds("ip route show table 52 | grep 10.77.0.0/24", timeout=60)
        pc.wait_until_succeeds("ip route show table 52 | grep default", timeout=60)
        friend.succeed(http("192.168.1.20"))
        pc.succeed(http("192.168.1.40"))
        reaches(laptop, PC[0])
        blocked(friend, PC[0])
        # Une adresse de membre dans une de ces routes n'est pas sur le réseau local.
        for args in [
            "group add jeux",
            "member add jeux carl",
            "device add carl tour 10.77.0.5",
        ]:
            pc.succeed(f"loquet {args}")
        t.assertNotIn("conflicts", json.loads(status("--json")))
        pc.succeed("loquet group remove jeux", "tailscale set --accept-routes=false --exit-node=")

    with subtest("un nouvel appareil du compte entre tout seul"):
        remove("friend")
        forget_identity(friend)
        FRIEND = join(friend, "owner")
        pc.wait_until_succeeds(f"getent ahostsv4 friend | grep '^{FRIEND[0]} '", timeout=30)
        t.assertEqual(problem("friend"), {"taken": ["friend", "own_device"]})
        pc.succeed("loquet group remove amis")
        for address in PC:
            friend.wait_until_succeeds(http(address), timeout=60)
            reaches(friend, address)
        for address in FRIEND:
            reaches(pc, address)
        t.assertEqual(sorted(own_devices()), ["friend", "laptop"])

    with subtest("un appareil retiré perd son accès, connexion en cours comprise"):
        for port in [3600, 3601]:
            start_drip(friend, PC[0], port)
        remove("friend")
        friend.wait_until_fails(http(PC[0]), timeout=60)
        retry(lambda _: list(own_devices()) == ["laptop"], timeout_seconds=30)
        for port in [3600, 3601]:
            t.assertFalse(drip_moves(friend, port), port)
        forget_identity(friend)
        # Sous l'autre compte, la même machine rejoint bien le tunnel, et rien d'autre.
        FRIEND = join(friend, "other")
        for address in PC:
            tunnel_works(friend, address)
            blocked(friend, address)

    with subtest("sans pare-feu, Tailscale s'arrête ; il revient avec lui"):
        pc.succeed("systemctl stop nftables.service")
        blocked(friend, PC[0])
        pc.succeed("systemctl start nftables.service")
        laptop.wait_until_succeeds(http(PC[0]), timeout=60)
        blocked(friend, PC[0])

    def restart():
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("tailscaled.service")
        for source in [laptop, friend]:
            tunnel_works(source, PC[0])

    with subtest("la coupure d'urgence arrête les groupes et laisse Mes PC, même après un redémarrage"):
        PC_BY_WIREGUARD = "${wireguard.addresses.pc}"

        def only_own_devices_pass():
            t.assertTrue(json.loads(status("--json"))["lockdown"])
            laptop.fail(http(PC_BY_WIREGUARD))
            for address in PC:
                reaches(laptop, address)
                blocked(friend, address)
            for address in LAPTOP:
                reaches(pc, address)
            published_port_is_ours()

        laptop.wait_until_succeeds(http(PC_BY_WIREGUARD), timeout=60)
        connections = [(laptop, PC[0], 3600), (laptop, PC[0], 3601), (pc, LAPTOP[0], 3600)]
        for machine, address, port in connections:
            start_drip(machine, address, port)
        pc.succeed("su owner -c 'loquet lockdown'")
        only_own_devices_pass()
        pc.succeed("systemctl reload nftables.service")
        only_own_devices_pass()
        for machine, _, port in connections:
            t.assertTrue(drip_moves(machine, port), (machine.name, port))
        restart()
        only_own_devices_pass()
        pc.succeed("loquet lockdown --lift")
        laptop.wait_until_succeeds(http(PC_BY_WIREGUARD), timeout=60)

    with subtest("au démarrage, la dernière liste connue suffit"):
        pc.succeed("touch /var/lib/not-followed")
        restart()
        pc.fail("systemctl is-active loquet-own-devices.service")
        published_port_is_ours()
        for address in PC:
            reaches(laptop, address)
            blocked(friend, address)
        t.assertEqual(list(own_devices()), ["laptop"])

    with subtest("une liste illisible bloque tout, sans arrêter le pare-feu"):
        pc.succeed("echo '{' > /var/lib/loquet/own-devices.json")
        restart()
        pc.succeed("systemctl is-active nftables.service")
        blocked(laptop, PC[0])
        blocked(friend, PC[0])

    with subtest("la liste est retrouvée dès que tailscaled répond"):
        pc.succeed("rm /var/lib/not-followed", "systemctl start loquet-own-devices.service")
        laptop.wait_until_succeeds(http(PC[0]), timeout=30)
        blocked(friend, PC[0])
  '';
}
