# Le tunnel complet comme simple client WireGuard : deux configs importées, aucun groupe, un
# PC en DHCP dont le DNS est tenu par resolvconf. Et un lien de NixOS qui laisse Internet
# passer en direct quand il tombe, sans réseau local pendant ce temps.
{ lib, loquetModule }:

let
  internet = import ./internet.nix { inherit lib loquetModule; };
  inherit (internet) addresses keys;

  config =
    {
      name,
      address,
      endpoint,
      allowed,
      dns ? "",
    }:
    ''
      [Interface]
      PrivateKey = ${keys.pc.private}
      Address = ${address}
      ${dns}
      [Peer]
      PublicKey = ${keys.${name}.public}
      Endpoint = ${endpoint}:${toString internet.port}
      AllowedIPs = ${allowed}
    '';
  maison = {
    name = "maison";
    address = "10.90.0.2/24, fd90::2/64";
    # Par son nom : pendant le tunnel, le DNS ne peut plus servir à le retrouver.
    endpoint = "maison.test";
    allowed = "0.0.0.0/0, ::/0";
    dns = "DNS = 10.90.0.1, maison.lan";
  };
in
{
  name = "loquet-full-tunnel-import";

  nodes = internet.nodes // {
    box = {
      imports = [ internet.nodes.box ];
      services.dnsmasq.settings = {
        interface = [ "eth1" ];
        # Le plus court qu'il accepte : renouvelé toutes les minutes.
        dhcp-range = [ "192.168.1.20,192.168.1.20,2m" ];
        dhcp-option = [
          "option:router,${addresses.box}"
          "option:dns-server,${addresses.box}"
        ];
        log-dhcp = true;
      };
    };

    pc = { pkgs, ... }: {
      imports = [ internet.nodes.pc ];
      environment.systemPackages = [ pkgs.jq ];
      networking = {
        defaultGateway = lib.mkForce null;
        nameservers = lib.mkForce [ ];
        interfaces.eth1 = {
          useDHCP = true;
          ipv4.addresses = lib.mkOverride 40 [ ];
        };
        # dhcpcd ne doit pas toucher à l'IPv6, fixe ici.
        dhcpcd.extraConfig = "noipv6";
      };
      environment.etc = {
        "maison.conf".text = config maison;
        "bureau.conf".text = config {
          name = "bureau";
          address = "10.91.0.2/32";
          endpoint = addresses.bureau;
          # Tout Internet, comme l'écrivent d'autres programmes.
          allowed = "0.0.0.0/1, 128.0.0.0/1";
        };
        "partiel.conf".text = config (maison // { allowed = "10.90.0.0/24"; });
        "perdu.conf".text = config (maison // { endpoint = "absent.test"; });
      };
      services.loquet.links.wg-direct = {
        addresses = [ "10.91.0.2" ];
        privateKeyFile = "/etc/wireguard.key";
        autoStart = false;
        server = {
          publicKey = keys.bureau.public;
          endpoint = "${addresses.bureau}:${toString internet.port}";
        };
        fullTunnel = {
          allow = true;
          dns = [ "10.91.0.1" ];
          allowLan = false;
          onFailure = "direct";
        };
      };
    };
  };

  testScript = internet.helpers + ''
    def renews(timeout=100):
        """Le client DHCP garde son adresse : la box reçoit une nouvelle demande."""
        count = "journalctl -u dnsmasq | grep -c 'DHCPACK(eth1)'"
        before = int(box.succeed(count))
        box.wait_until_succeeds(f"test $({count}) -gt {before}", timeout=timeout)
        pc.succeed("ip address show dev eth1 | grep -w 192.168.1.20")

    def resolv_conf():
        return pc.succeed("cat /etc/resolv.conf")

    start_all()
    for machine in [box, maison, bureau, web, pc]:
        machine.wait_for_unit("multi-user.target")

    with subtest("en direct, tout sort par la box, et la recherche le voit"):
        exits_by(DIRECT, DIRECT6, timeout=60)
        dns_answers("box", timeout=60)
        leaks_are_seen()
        dns_before = resolv_conf()
        t.assertIn(BOX, dns_before)

    with subtest("importer garde le DNS et dit si tout Internet peut passer"):
        output = run("import /etc/maison.conf")
        t.assertIn("loquet vpn on lq-maison", output)
        kept, removed = output.split("Retiré")
        t.assertIn("DNS : 10.90.0.1", kept)
        t.assertIn("tout Internet pendant le tunnel complet", kept)
        t.assertIn("DNS", removed)
        run("import /etc/bureau.conf", "import /etc/perdu.conf")
        t.assertNotIn("vpn on", run("import /etc/partiel.conf"))
        shown = run("vpn")
        for name in ["lq-maison (maison.test:51820): éteint", "lq-bureau", "lq-perdu", "wg-direct"]:
            t.assertIn(name, shown)
        t.assertNotIn("lq-partiel", shown)
        t.assertNotIn("${keys.pc.private}", output + shown)

    with subtest("ce qui ne fait pas passer tout Internet est refusé"):
        refused("vpn on partiel", "AllowedIPs = 0.0.0.0/0")
        # Le DNS ne connaît pas son serveur : Internet n'est pas bloqué pour autant.
        status_code, output = pc.execute(loquet("vpn on perdu", "root"))
        t.assertEqual(status_code, 1)
        t.assertIn("n'a pas démarré", output)
        t.assertIsNone(tunnel())
        pc.wait_until_fails("ip link show lq-perdu", timeout=10)
        exits_by(DIRECT, DIRECT6)

    with subtest("un lien importé avant que Loquet ne le retienne marche encore"):
        pc.succeed(
            "systemctl stop loquetd.service",
            "cp -a /var/lib/loquet/groups.json /tmp/kept.json",
            "jq -c 'del(.links[].carries, .links[].dns)' /tmp/kept.json > /var/lib/loquet/groups.json",
        )
        t.assertIn("lq-maison", run("link list"))
        refused("vpn on maison", "importe-la à nouveau")
        pc.succeed("systemctl stop loquetd.service", "cp -a /tmp/kept.json /var/lib/loquet/groups.json")

    with subtest("n'importe quel programme peut importer un lien, pas y mettre tout le trafic"):
        for _ in range(2):
            refused("vpn on maison", "Mot de passe non donné")
        t.assertIsNone(tunnel())
        exits_by(DIRECT, DIRECT6)
        run("vpn on maison", "vpn off", user="root")
        # Ensuite, plus rien n'est demandé, même après un arrêt de loquetd.
        pc.succeed("systemctl stop loquetd.service")
        run("vpn on maison", "vpn off")
        # Sauf si le lien est remplacé, même par le même.
        run("link remove lq-maison", "import /etc/maison.conf")
        refused("vpn on maison", "Mot de passe non donné")
        run("vpn on maison", "vpn on bureau", "vpn off", user="root")

    with subtest("un lien remplacé pendant qu'il démarre n'hérite pas du mot de passe"):
        run("group add piege", "group link piege lq-perdu", "member add piege eve", user="root")
        run("device add eve poste 10.91.0.9", "open piege")
        pc.execute("(" + loquet("vpn on perdu", "root") + ") >/tmp/on 2>&1 &")
        pc.succeed("sleep 2")
        run("link remove lq-perdu", "import /etc/bureau.conf --name perdu")
        run("group link piege lq-perdu", "open piege")
        pc.wait_until_succeeds("test -s /tmp/on", timeout=20)
        t.assertIn("Rien n'a changé", pc.succeed("cat /tmp/on"))
        t.assertIsNone(tunnel())
        run("group remove piege", "link remove lq-perdu")
        exits_by(DIRECT, DIRECT6)

    with subtest("sans aucun groupe, tout Internet passe par un lien importé"):
        with NoLeak("on"):
            output = run("vpn on maison")
            box.succeed(": > /tmp/leaks")
            t.assertIn("Tunnel complet (lq-maison)\n  actif", output)
            exits_by(MAISON, MAISON6)
            dns_answers("maison")
            t.assertNotIn(BOX, resolv_conf())
            pc.succeed(http(BOX))
            for port in [80, 3500]:
                maison.fail(http("10.90.0.2", port))
            maison.fail(receives("10.90.0.2"))
            renews()
        t.assertEqual(status()["groups"], [])
        refused("link remove lq-maison", "loquet vpn off")

    with subtest("son serveur se retrouve sans DNS quand le lien redémarre"):
        with NoLeak("restart"):
            pc.succeed("ip link delete lq-maison")
            exits_by(MAISON, MAISON6, timeout=40)
            pc.succeed("systemctl restart nftables.service")
            exits_by(MAISON, MAISON6, timeout=40)
            dns_answers("maison")

    with subtest("les groupes et le tunnel se partagent le lien"):
        run("group add jeux", "group link jeux lq-maison", "permission add jeux in tcp 3600")
        run("member add jeux alice", user="root")
        run("device add alice serveur 10.90.0.1", "open jeux")
        pc.succeed(http("10.90.0.1"))
        start_drip(maison, "10.90.0.2", "alice")
        run("vpn off")
        exits_by(DIRECT, DIRECT6)
        grows(maison, "alice")
        run("vpn on maison")
        exits_by(MAISON, MAISON6)
        grows(maison, "alice")
        run("close jeux")
        pc.fail(http("10.90.0.1"))
        maison.fail(receives("10.90.0.2"))
        exits_by(MAISON, MAISON6)
        dns_answers("maison")
        run("group remove jeux")

    with subtest("sans DNS déclaré, c'est dit, et celui de la box ne voit rien"):
        with NoLeak("switch"):
            output = run("vpn on bureau")
            t.assertIn("DNS : aucun n'est déclaré", output)
            t.assertIn("IPv6 : bloquée", output)
            exits_by(BUREAU)
            pc.wait_until_succeeds(f"grep {BOX} /etc/resolv.conf", timeout=10)
            pc.fail("getent ahostsv4 qui.test")
            pc.wait_until_fails("ip link show lq-maison", timeout=10)

    with subtest("éteindre rend le DNS exactement comme avant"):
        run("vpn on maison", "vpn off")
        t.assertEqual(resolv_conf(), dns_before)
        exits_by(DIRECT, DIRECT6)
        dns_answers("box")
        pc.wait_until_fails("ip link show lq-maison", timeout=10)
        t.assertEqual(pc.succeed("ip rule | wc -l").strip(), "3")

    with subtest("sans réseau local, le DHCP marche encore"):
        with NoLeak("no lan"):
            output = run("vpn on wg-direct")
            box.succeed(": > /tmp/leaks")
            t.assertIn("Réseau local : injoignable", output)
            exits_by(BUREAU)
            dns_answers("bureau")
            pc.fail(http(BOX))
            pc.fail(f"ping -c1 -W2 {BOX}")
            renews()
            exits_by(BUREAU)

    with subtest("le tunnel perdu laisse passer en direct si on l'a choisi, et revient seul"):
        bureau.succeed("ip link set wg0 down")
        tunnel_is("wg-direct", "direct", timeout=90)
        t.assertIn("Internet passe en direct", run("status"))
        exits_by(DIRECT, DIRECT6)
        dns_answers("box")
        t.assertEqual(resolv_conf(), dns_before)
        bureau.succeed("ip link set wg0 up")
        tunnel_is("wg-direct", "active", timeout=60)
        exits_by(BUREAU)
        dns_answers("bureau")
        pc.succeed("ip link delete wg-direct")
        exits_by(BUREAU, timeout=40)
        run("vpn off")
        t.assertEqual(resolv_conf(), dns_before)
        exits_by(DIRECT, DIRECT6)
        pc.wait_until_fails("ip link show wg-direct", timeout=10)

    with subtest("il ne revient pas après un redémarrage"):
        run("vpn on maison")
        exits_by(MAISON, MAISON6)
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        exits_by(DIRECT, DIRECT6, timeout=60)
        dns_answers("box", timeout=60)
        t.assertIsNone(tunnel())
        pc.fail("ip link show lq-maison")
  '';
}
