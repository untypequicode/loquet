# Mes PC par Tailscale pendant un tunnel complet : ils restent joignables, et leur trafic
# chiffré suit le tunnel. headscale tourne sur `web`, `bureau` est un appareil du même compte.
{ lib, loquetModule }:

let
  internet = import ./internet.nix { inherit lib loquetModule; };
  inherit (internet) addresses keys;
  tailscale = import ./headscale.nix { serverAddress = addresses.web; };
in
{
  name = "loquet-full-tunnel-tailscale";

  nodes = {
    inherit (internet.nodes) box maison;

    web = {
      imports = [
        internet.nodes.web
        tailscale.server
      ];
      # Le port habituel de headscale est pris par `echo.nix`.
      services.headscale.port = 8081;
      services.nginx.virtualHosts.headscale.locations."/".proxyPass = lib.mkForce "http://127.0.0.1:8081";
    };

    bureau.imports = [
      internet.nodes.bureau
      tailscale.onTailscale
    ];

    pc = {
      imports = [
        internet.nodes.pc
        tailscale.onTailscale
      ];
      services.resolved.enable = true;
      services.loquet.links.wg-maison = {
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
    };
  };

  testScript = internet.helpers + ''
    def connections_go_on():
        grows(pc, "tailscale", timeout=60)
        grows(bureau, "tailscale", timeout=60)

    def headscale(args):
        return json.loads(web.succeed(f"headscale {args} -o json"))

    def join(machine):
        machine.wait_for_unit("tailscaled.service")
        machine.succeed(
            "tailscale up --login-server https://headscale --timeout 60s --auth-key " + key, timeout=90
        )
        return machine.succeed("tailscale ip -4").strip()

    start_all()
    for machine in [box, maison, bureau, web, pc]:
        machine.wait_for_unit("multi-user.target")
    web.wait_for_unit("headscale.service")
    web.wait_for_open_port(443)
    user = headscale("users create moi")["id"]
    key = headscale(f"preauthkeys create -u {user} --reusable --expiration 24h")["key"]
    peer, own = join(bureau), join(pc)
    exits_by(DIRECT, DIRECT6, timeout=60)

    with subtest("en direct, Mes PC se joignent par Tailscale"):
        pc.wait_until_succeeds(http(peer), timeout=60)
        bureau.wait_until_succeeds(http(own), timeout=60)
        start_drip(pc, peer, "tailscale")
        start_drip(bureau, own, "tailscale")

    with subtest("pendant le tunnel aussi, et rien ne passe à côté"):
        run("vpn on wg-maison")
        connections_go_on()
        with NoLeak("tailscale", [f"tailscale ping -c1 --timeout 1s {peer}"]):
            exits_by(MAISON, MAISON6)
            dns_answers("maison")
            connections_go_on()
            pc.succeed(http(peer))
            bureau.succeed(http(own))
            pc.succeed("systemctl restart nftables.service")
            pc.wait_until_succeeds(http(peer), timeout=60)
            exits_by(MAISON, MAISON6, timeout=40)
        t.assertEqual([device["name"] for device in status()["own_devices"]], ["bureau"])

    with subtest("le DNS de Tailscale répond encore"):
        for address in ["100.100.100.100", "fd7a:115c:a1e0::53"]:
            pc.succeed(f"dig +tries=1 +time=3 +short @{address} bureau.tailnet | grep -w {peer}")

    with subtest("une box ne peut pas se faire passer pour un appareil de Mes PC"):
        peer6 = bureau.succeed("tailscale ip -6").strip()
        box.succeed(f"ip address add {peer6}/128 dev eth1 nodad", f"ip address add {peer}/32 dev eth1")
        pc.succeed(
            "ip -6 route add fd7a:115c:a1e0::/48 dev eth1 proto ra metric 1024",
            "ip route add 100.64.0.0/10 dev eth1",
            "sleep 8",
        )
        box.succeed(
            "systemd-run -u pieges -E PATH=/run/current-system/sw/bin sh -c"
            f" 'exec tcpdump -lnni eth1 \"tcp and (host {peer6} or host {peer})\" > /tmp/pieges'"
        )
        box.wait_until_succeeds("journalctl -u pieges | grep 'listening on eth1'", timeout=20)
        for host in [peer, f"[{peer6}]"]:
            pc.succeed(http(host) + f" | grep -vx {BOX}")
        # Sans Tailscale non plus.
        pc.succeed("systemctl stop tailscaled.service")
        for host in [peer, f"[{peer6}]"]:
            pc.fail(http(host))
        t.assertEqual(box.succeed("sleep 2; cat /tmp/pieges"), "")
        pc.succeed(
            "ip -6 route del fd7a:115c:a1e0::/48 dev eth1",
            "ip route del 100.64.0.0/10 dev eth1",
            "systemctl start tailscaled.service",
        )
        box.succeed(f"ip address del {peer6}/128 dev eth1", f"ip address del {peer}/32 dev eth1")
        pc.wait_until_succeeds(http(peer), timeout=60)

    with subtest("et après"):
        start_drip(pc, peer, "tailscale")
        start_drip(bureau, own, "tailscale")
        run("vpn off")
        exits_by(DIRECT, DIRECT6)
        connections_go_on()
  '';
}
