# `loquet check`, comparé à chaque fois au vrai trafic : alice est dans un groupe
# permanent, alice et bob sont dans des groupes limités.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses addresses6 keys;

  echo = import ./echo.nix;

  # Personne au bout : ce test regarde seulement si son tunnel tourne.
  importedConfig = ''
    [Interface]
    PrivateKey = ${keys.alice.private}
    Address = 10.95.0.2/32
    [Peer]
    PublicKey = ${keys.server.public}
    Endpoint = 192.168.1.99:51820
  '';
in
{
  name = "loquet-check";

  nodes =
    network.nodes
    // {
      pc =
        { pkgs, ... }:
        let
          image = pkgs.dockerTools.buildImage {
            name = "web";
            tag = "test";
            copyToRoot = [ pkgs.busybox ];
            config.Cmd = [
              "httpd"
              "-f"
              "-p"
              "80"
            ];
          };
          # Des services qui n'écoutent pas partout.
          listeners = {
            local = "TCP-LISTEN:8001,bind=127.0.0.1";
            local-network = "TCP-LISTEN:8002,bind=192.168.2.20";
            ipv6-only = "TCP6-LISTEN:8003,ipv6only=1";
            link-only = "TCP-LISTEN:8004,bind=${addresses.pc},ip-freebind";
            other-interface = "TCP6-LISTEN:8005,ipv6only=0,so-bindtodevice=eth2";
            local-udp = "UDP-RECVFROM:5002,bind=127.0.0.1";
            link-only-udp = "UDP-RECVFROM:5003,bind=${addresses.pc},ip-freebind";
          };
        in
        {
          imports = [
            network.nodes.pc
            echo
          ];
          environment.etc = {
            "web.tar.gz".source = image;
            "box.conf".text = importedConfig;
            "wg-friends.key" = {
              text = keys.pc.private;
              mode = "0400";
            };
          };
          systemd.services = lib.mapAttrs' (
            name: address:
            lib.nameValuePair "listen-${name}" {
              wantedBy = [ "multi-user.target" ];
              wants = [ "network-online.target" ];
              after = [ "network-online.target" ];
              serviceConfig = {
                ExecStart = "${lib.getExe pkgs.socat} ${address},fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat";
                Restart = "always";
                RestartSec = 1;
              };
            }
          ) listeners;
          virtualisation.docker.enable = true;
          specialisation.nftables-backend.configuration.virtualisation.docker = {
            daemon.settings.firewall-backend = "nftables";
            extraPackages = [ pkgs.nftables ];
          };
          # Avec nftables, Docker ne l'active pas de lui-même.
          boot.kernel.sysctl."net.ipv4.ip_forward" = 1;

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
              members.alice.devices.laptop.addresses = [ addresses.alice ];
              incoming.tcp = [ 80 ];
            };
          };
        };
    }
    // lib.genAttrs [ "alice" "bob" ] (name: {
      imports = [
        network.nodes.${name}
        echo
      ];
    });

  testScript = ''
    import json

    PC, PC6 = "${addresses.pc}", "[${addresses6.pc}]"
    ALICE, BOB, BOB6 = "${addresses.alice}", "${addresses.bob}", "${addresses6.bob}"

    def loquet(args, user="owner", lang="fr_FR"):
        return f"su {user} -c 'LANG={lang}.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="owner"):
        for args in commands:
            output = pc.succeed(loquet(args, user))
        return output

    def no_answer(args, explanation, user="owner"):
        status, output = pc.execute(loquet(f"check {args}", user))
        t.assertEqual(status, 2, output)
        t.assertIn(explanation, output)

    def reaches(machine, address, protocol, port):
        """Le vrai trafic, depuis cette adresse du membre."""
        pc_address, source = (PC6, f"[{address}]") if ":" in address else (PC, address)
        if protocol == "tcp":
            attempt = f"socat -u OPEN:/dev/null TCP:{pc_address}:{port},bind={source},connect-timeout=3"
        else:
            attempt = f"echo hello | socat -t2 - UDP:{pc_address}:{port},bind={source} | grep hello"
        status, _ = machine.execute(attempt)
        return status == 0

    def check(machine, port, answer, reason=None, protocol="tcp", **details):
        """La réponse de Loquet, qui doit être celle du vrai trafic à chaque adresse."""
        status, output = pc.execute(loquet(f"check {machine.name} {protocol} {port} --json"))
        t.assertTrue(output.startswith("{"), output)
        found = json.loads(output)
        t.assertEqual(status, {"yes": 0, "no": 1, "unknown": 2}[answer], output)
        expected = {"member": machine.name, "protocol": protocol, "port": port, "answer": answer}
        if reason:
            expected |= {"reason": reason} | details
        addresses = found.pop("addresses")
        t.assertEqual(found, expected)
        for one in addresses:
            if one["answer"] != "unknown":
                passes = reaches(machine, one["address"], protocol, port)
                t.assertEqual(one["answer"] == "yes", passes, one)
        return {one["address"]: one for one in addresses}

    start_all()
    for machine in [server, alice, bob, pc]:
        machine.wait_for_unit("multi-user.target")
    alice.wait_until_succeeds(f"curl -sf -m 3 http://{PC}/", timeout=60)

    run(
        "group add jeux",
        "member add jeux alice",
        "member add jeux bob",
        f"device add bob portable {BOB} {BOB6}",
        "permission add jeux in tcp 8001-8099",
        "permission add jeux in udp 5000-5004",
        "group add travail",
        "member add travail bob",
        "permission add travail in tcp 80",
        user="root",
    )

    with subtest("membre sans adresse dans le groupe qui a l'autorisation"):
        # Celle d'alice n'est déclarée que dans le groupe permanent.
        check(alice, 8080, "no", "no_address", group="jeux")
        run(f"device add alice laptop {ALICE}", user="root")

    with subtest("oui, et la réponse dit ce qu'elle ne voit pas"):
        check(alice, 80, "yes")
        output = run("check alice 80")
        t.assertIn("Oui : alice peut joindre TCP 80 sur ce PC.\n", output)
        t.assertIn("Ce test ne voit pas les blocages sur la machine du membre.", output)
        t.assertIn("Yes: alice can reach TCP 80", pc.succeed(loquet("check alice 80", lang="en_US")))

    with subtest("groupe éteint, qu'il ait l'autorisation ou non"):
        check(bob, 8080, "no", "group_off", group="jeux")
        check(bob, 80, "no", "group_off", group="travail")
        check(bob, 5000, "no", "group_off", protocol="udp", group="jeux")
        t.assertEqual(check(bob, 3500, "no", "group_off", group="travail")[BOB]["answer"], "no")
        status, output = pc.execute(loquet("check bob 8080"))
        t.assertEqual(status, 1, output)
        t.assertIn("Non : bob ne peut pas joindre TCP 8080 sur ce PC.\nLe groupe « jeux » est éteint", output)
        t.assertIn("Ce test ne voit pas les blocages sur la machine du membre.", output)
        run("close friends")
        check(alice, 80, "no", "group_off", group="friends")
        run("open friends")
        check(alice, 80, "yes")

    with subtest("une ouverture partielle ne vaut que pour ce qu'elle contient"):
        run("open jeux --member bob in tcp 8080")
        check(bob, 8080, "yes")
        check(bob, 8001, "no", "group_off", group="jeux")
        run("open jeux --member bob")
        check(bob, 8080, "yes")
        check(alice, 8080, "no", "group_off", group="jeux")

    with subtest("autorisation absente"):
        # Le service écoute, et un autre groupe actif d'alice n'y change rien.
        check(bob, 3500, "no", "not_permitted")
        check(alice, 3500, "no", "not_permitted")
        # `travail` a l'autorisation : l'ouvrir suffirait.
        check(bob, 80, "no", "group_off", group="travail")
        # Le protocole compte.
        check(bob, 5000, "no", "not_permitted")
        check(bob, 5000, "yes", protocol="udp")

    with subtest("service qui n'écoute pas"):
        check(bob, 8010, "no", "not_listening")
        check(bob, 5004, "no", "not_listening", protocol="udp")

    with subtest("service autorisé qui n'écoute pas sur l'adresse du lien"):
        for unit in ["local", "local-network", "ipv6-only", "link-only", "other-interface"]:
            pc.wait_for_unit(f"listen-{unit}")
        pc.wait_for_open_port(8001)
        check(bob, 8001, "no", "listens_elsewhere", listening_on=["127.0.0.1"])
        check(bob, 5002, "no", "listens_elsewhere", protocol="udp", listening_on=["127.0.0.1"])
        check(bob, 8002, "no", "listens_elsewhere", listening_on=["192.168.2.20"])
        check(bob, 8005, "no", "not_listening")
        status, output = pc.execute(loquet("check bob 8001"))
        t.assertEqual(status, 1, output)
        t.assertIn("L'accès est autorisé, mais le service n'écoute que sur ce PC (127.0.0.1).", output)

    with subtest("une seule des adresses du membre passe"):
        found = check(bob, 8003, "yes")
        t.assertEqual([found[BOB]["answer"], found[BOB6]["answer"]], ["no", "yes"])
        for port, protocol in [(8004, "tcp"), (5003, "udp")]:
            found = check(bob, port, "yes", protocol=protocol)
            t.assertEqual([found[BOB]["answer"], found[BOB6]["answer"]], ["yes", "no"])
        output = run("check bob 8004")
        t.assertIn(f"  portable ({BOB}): oui\n  portable ({BOB6}): non. L'accès est autorisé", output)

    with subtest("ouverture expirée, même sans loquetd, puis fermée"):
        run("close jeux", "open jeux --member bob --for 3s")
        pc.succeed("systemctl stop loquetd.socket loquetd.service", "sleep 5", "systemctl start loquetd.socket")
        for port in [8080, 8010, 3500]:
            check(bob, port, "no", "opening_expired", group="jeux")
        check(alice, 8080, "no", "group_off", group="jeux")
        # loquetd l'a retenu.
        pc.succeed("systemctl stop loquetd.service")
        check(bob, 8080, "no", "opening_expired", group="jeux")
        run("open jeux --member bob")
        check(bob, 8080, "yes")
        run("close jeux")
        check(bob, 8080, "no", "group_off", group="jeux")
        run("open jeux --for 1s")
        pc.sleep(3)
        check(bob, 8080, "no", "opening_expired", group="jeux")
        run("close jeux")
        check(bob, 8080, "no", "group_off", group="jeux")

    with subtest("adresse désactivée par un conflit"):
        run("open jeux")
        check(alice, 8080, "yes")
        for address in [ALICE, BOB]:
            pc.succeed(f"ip address add {address}/32 dev eth2")
        alice.wait_until_fails(f"curl -sf -m 3 http://{PC}/", timeout=30)
        check(alice, 8080, "no", "address_disabled", conflict="own_address")
        # L'adresse IPv6 de bob n'a pas de conflit.
        t.assertEqual(check(bob, 8080, "yes")[BOB]["reason"], "address_disabled")
        for address in [ALICE, BOB]:
            pc.succeed(f"ip address del {address}/32 dev eth2")
        alice.wait_until_succeeds(f"curl -sf -m 3 http://{PC}/", timeout=30)
        check(alice, 8080, "yes")

    with subtest("port redirigé, sans aucun service sur ce PC"):
        pc.succeed(
            "nft add table ip owner",
            "nft 'add chain ip owner forward_ports { type nat hook prerouting priority -110; }'",
            "nft add rule ip owner forward_ports tcp dport { 8095, 8097-8098 } dnat to 192.168.2.30:80",
            "nft add rule ip owner forward_ports iifname eth2 tcp dport 8096 dnat to 192.168.2.30:80",
        )
        check(bob, 8095, "unknown", "redirected")
        check(bob, 8098, "unknown", "redirected")
        # Redirigé seulement depuis le réseau local, puis pas du tout.
        check(bob, 8096, "no", "not_listening")
        check(bob, 8099, "no", "not_listening")
        pc.succeed("nft delete table ip owner")

    with subtest("port publié par Docker"):
        def published():
            pc.wait_until_succeeds("curl -s -m 3 http://192.168.1.20:8090/", timeout=60)
            check(alice, 8090, "unknown", "redirected")
            t.assertTrue(reaches(alice, ALICE, "tcp", 8090))
            # Ce conteneur n'a pas d'IPv6 : Docker la relaie par un programme de ce PC.
            t.assertEqual(check(bob, 8090, "yes")[BOB]["reason"], "redirected")
            # Publié pour ce PC seulement.
            pc.succeed("curl -s -m 3 http://127.0.0.1:8091/")
            check(bob, 8091, "no", "listens_elsewhere", listening_on=["127.0.0.1"])
            check(bob, 8080, "yes")
            t.assertIn("Impossible à dire : alice a l'autorisation", pc.execute(loquet("check alice 8090"))[1])

        pc.wait_for_unit("docker")
        pc.succeed(
            "docker load < /etc/web.tar.gz",
            "docker run -d --init --restart always -p 8090:80 -p 127.0.0.1:8091:80 web:test",
        )
        published()
        # Docker peut aussi écrire ses règles avec nftables.
        pc.succeed(
            "systemctl stop docker.socket docker nftables",
            "nft flush ruleset",
            "systemctl start nftables",
            # Pare-feu arrêté, un changement de réseau échoue puis réessaie : NixOS y verrait une panne.
            "systemctl start loquet-network",
            "/run/booted-system/specialisation/nftables-backend/bin/switch-to-configuration test >&2",
            "systemctl start docker",
            "docker info -f '{{.FirewallBackend.Driver}}' | grep nftables",
        )
        alice.wait_until_succeeds(f"curl -sf -m 3 http://{PC}/", timeout=60)
        published()

    with subtest("lien arrêté"):
        run("open jeux")
        pc.succeed("systemctl stop loquet-link-wg-friends")
        check(bob, 8080, "no", "link_stopped", link="wg-friends")
        # Avant le groupe éteint et l'autorisation absente.
        run("close jeux")
        check(bob, 9000, "no", "link_stopped", link="wg-friends")
        check(alice, 80, "no", "link_stopped", link="wg-friends")
        pc.succeed("systemctl start loquet-link-wg-friends")
        alice.wait_until_succeeds(f"curl -sf -m 3 http://{PC}/", timeout=60)
        check(alice, 80, "yes")

    with subtest("coupure d'urgence, avant toute autre raison"):
        run("open jeux", "lockdown")
        for port in [8080, 3500, 8001]:
            check(bob, port, "no", "lockdown")
        check(alice, 80, "no", "lockdown")
        run("lockdown --lift", user="root")
        check(alice, 80, "yes")
        check(bob, 8080, "no", "group_off", group="jeux")

    with subtest("un lien importé qui ne sert pas n'est pas une panne"):
        run(
            "import /etc/box.conf",
            "group add boite",
            "group link boite lq-box",
            "member add boite carol",
            "permission add boite in tcp 8080",
            user="root",
        )
        def carol(reason):
            status, output = pc.execute(loquet("check carol 8080 --json"))
            t.assertEqual((status, json.loads(output).get("reason")), (1 if reason else 0, reason), output)

        carol("no_address")
        run("device add carol tour 10.95.0.3", user="root")
        carol("group_off")
        run("open boite")
        pc.wait_until_succeeds("ip link show up dev lq-box | grep .", timeout=30)
        carol(None)
        pc.succeed("systemctl stop loquet-imported-link@lq-box")
        carol("link_stopped")

    with subtest("sans réponse, le code est 2"):
        no_answer("dave 80", "Aucun membre « dave »")
        no_answer("bob", "Il manque un argument")
        for port in ["0", "65536", "80-90", "web"]:
            no_answer(f"bob {port}", f"Port invalide : {port}")
        no_answer("bob 80 90", "Argument inattendu : 90")
        no_answer("bob 80", "Ce compte n'a pas le droit", user="stranger")
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        no_answer("bob 80", "Loquet ne répond pas")
  '';
}
