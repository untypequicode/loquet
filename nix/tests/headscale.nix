# Tailscale dans les tests, sans vrai compte : headscale remplace son serveur.
#
# headscale ne sait pas partager un appareil entre deux comptes : ce cas est joué
# par un autre compte du même serveur, que le PC voit de la même façon.
{ serverAddress }:

let
  # Un certificat de test : la clé n'a aucune valeur.
  certificate =
    pkgs:
    pkgs.runCommand "test-certificate" { nativeBuildInputs = [ pkgs.openssl ]; } ''
      mkdir $out
      openssl req -x509 -newkey rsa:2048 -sha256 -days 36500 -nodes \
        -subj /CN=headscale -addext subjectAltName=DNS:headscale \
        -out $out/cert.pem -keyout $out/key.pem
    '';
in
rec {
  server = { pkgs, ... }: {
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

  onTailscale = { pkgs, ... }: {
    imports = [ ./echo.nix ];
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
      "wg0"
    ];
  };

  # Une image Docker : un site sur le port 80, une connexion sans fin sur le 3600.
  webImage = { pkgs, ... }: {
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
  };

  # À placer au début du script de test.
  helpers = ''
    import json

    def http(host, port=80):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def udp(host, port):
        return f"echo hello | socat -t2 - UDP:{host}:{port} | grep hello"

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

    keys = {}

    def start_headscale(accounts, machines):
        start_all()
        server.wait_for_unit("headscale.service")
        server.wait_for_open_port(443)
        for machine in machines:
            machine.wait_for_unit("tailscaled.service")
        for account in accounts:
            user = headscale(f"users create {account}")["id"]
            key = headscale(f"preauthkeys create -u {user} --reusable --expiration 24h")["key"]
            keys[account] = key
  '';
}
