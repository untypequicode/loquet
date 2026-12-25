# La page des membres, vérifiée avec de vrais navigateurs de texte : chacun ne voit que ce qui
# lui est ouvert, et elle se tait dès que plus rien ne l'est.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses addresses6 keys;
in
{
  name = "loquet-member-page";

  nodes = network.nodes // {
    pc = { pkgs, ... }: {
      imports = [
        network.nodes.pc
        (import ./echo.nix)
      ];
      networking.hostName = "mon-pc";
      environment.systemPackages = [ pkgs.socat ];
      services.loquet = {
        memberPage.enable = true;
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
        groups.toujours = {
          link = "wg-friends";
          members.alice.devices.laptop.addresses = [ addresses.alice ];
          incoming.tcp = [ 80 ];
        };
      };
      environment.etc."wg-friends.key" = {
        text = keys.pc.private;
        mode = "0400";
      };
      users.users.owner.linger = true;
    };
  };

  testScript = ''
    import json
    import shlex

    PC, PC6 = "${addresses.pc}", "${addresses6.pc}"

    def run(*commands, user="root"):
        for args in commands:
            command = f"cd /tmp; LANG=fr_FR.UTF-8 loquet {args} 2>&1"
            output = pc.succeed(f"su {user} -c {shlex.quote(command)}")
        return output

    def get(path="/", host=PC, options="-H 'Accept-Language: fr'"):
        return f"curl -sfg --noproxy '*' -m 4 {options} 'http://{host}:7070{path}'"

    def seen(machine):
        return json.loads(machine.succeed(get("/loquet.json")))

    start_all()
    for machine in [server, alice, bob, neighbor, pc]:
        machine.wait_for_unit("multi-user.target")
    pc.wait_for_unit("loquet-member-page.socket")
    alice.wait_until_succeeds(get(), timeout=60)

    with subtest("un groupe permanent : alice voit ce qu'il lui donne"):
        page = alice.succeed(get())
        t.assertIn("Ouvert pour toi sur mon-pc", page)
        t.assertIn(f'href="http://{PC}:80/"', page)
        t.assertIn("sans limite", page)
        t.assertIn("Open to you on mon-pc", alice.succeed(get(options="")))
        t.assertNotIn("toujours", page)
        view = seen(alice)
        t.assertEqual(view["pc"], "mon-pc")
        [http] = view["open"]
        t.assertEqual((http["from"], http["seconds_left"], http["service"]), (80, None, None))
        t.assertIn("oui", run("check alice 7070").lower())

    with subtest("bob, à qui rien n'est ouvert, n'a pas même une réponse"):
        run("group add amis", "member add amis bob", "device add bob portable ${addresses.bob}")
        run("permission add amis in tcp 3500", "permission add amis in Minecraft")
        for host in [PC, f"[{PC6}]"]:
            bob.fail(get(host=host))
        pc.fail("su owner -c 'loquet check bob 7070'")
        # Même si le pare-feu le laissait passer.
        pc.succeed("nft insert rule inet loquet input tcp dport 7070 accept")
        pc.succeed("nft insert rule inet loquet output tcp sport 7070 accept")
        status, _ = bob.execute(get())
        t.assertNotEqual(status, 0)
        pc.succeed("systemctl reload nftables")

    with subtest("une ouverture s'affiche avec le temps qui reste, et chacun n'a que les siennes"):
        run("open amis --for 1h")
        bob.wait_until_succeeds(get(), timeout=20)
        page = bob.succeed(get())
        t.assertIn("encore 1 h", page)
        t.assertIn(f"Minecraft · {PC}:25565", page)
        t.assertNotIn(":80<", page)
        view = seen(bob)
        t.assertEqual(sorted({access["from"] for access in view["open"]}), [3500, 19132, 25565])
        for access in view["open"]:
            t.assertTrue(3500 < access["seconds_left"] <= 3600)
        t.assertEqual([a["from"] for a in seen(alice)["open"]], [80])

    with subtest("une seule autorisation ouverte : la page ne montre qu'elle"):
        run("close amis", "open amis in tcp 3500 --for 30min")
        t.assertEqual([a["from"] for a in seen(bob)["open"]], [3500])

    with subtest("un partage y est, pour son destinataire seulement"):
        run("close amis")
        pc.succeed("echo salut > '/home/owner/à lire.txt'; chown owner /home/owner/*")
        bob.fail(get())
        run("share '/home/owner/à lire.txt' --with bob", user="owner")
        [share] = seen(bob)["shares"]
        t.assertEqual((share["name"], share["is_folder"]), ("à lire.txt", False))
        t.assertEqual(bob.succeed(f"curl -sfg --noproxy '*' {shlex.quote(share['url'])}"), "salut\n")
        t.assertEqual(seen(alice)["shares"], [])
        t.assertIn("oui", run("check bob 7070").lower())
        run("share stop", user="owner")
        bob.fail(get())

    with subtest("un groupe qui ne donne rien ici ne montre pas la page"):
        run("group add sortie", "member add sortie bob", "permission add sortie out tcp 22")
        run("open sortie")
        bob.wait_until_succeeds(f"ping -c1 -W2 {PC}", timeout=20)
        bob.fail(get())
        pc.fail("loquet check bob 7070")
        run("group remove sortie")

    with subtest("ni le réseau local, ni un site piégé, ni un autre chemin"):
        for host in ["192.168.2.20", PC]:
            neighbor.fail(get(host=host))
        code = "-o /dev/null -w '%{http_code}'"
        def status_of(options="", path="/"):
            return alice.succeed(f"curl -sg --noproxy '*' -m 4 {code} {options} http://{PC}:7070{path}")
        t.assertEqual(status_of("-H 'Host: piege.example'"), "421")
        t.assertEqual(status_of("-X POST"), "405")
        t.assertEqual(status_of(path="/../etc/passwd"), "404")
        t.assertEqual(status_of("-H 'Host: mon-pc:7070'"), "200")
        t.assertNotIn("Access-Control", alice.succeed(get(options="-i")))

    with subtest("son compte ne peut rien demander d'autre, et personne ne le remplace"):
        def answer(user, request):
            pc.succeed(f"cat > /tmp/ask << 'FIN'\n{request}\nFIN")
            return pc.succeed(
                f"setpriv --reuid={user} --regid={user} --groups=loquet "
                "socat -t5 - UNIX:/run/loquet/loquetd.sock < /tmp/ask"
            )
        page = json.dumps({"member_page": {"from": "${addresses.alice}", "own": PC}})
        t.assertIn("mon-pc", answer("loquet-member-page", page))
        for request in ['"status"', '"lockdown"', '"shares"', '"relay_work"']:
            t.assertIn("not_authorized", answer("loquet-member-page", request))
        pc.succeed("getent group owner || groupadd owner")
        t.assertIn("not_authorized", answer("owner", page))

    with subtest("des connexions muettes ne la bloquent pas pour les autres"):
        run("open amis")
        bob.wait_until_succeeds(get(), timeout=20)
        bob.succeed(f"for i in $(seq 40); do (sleep 40 | curl -s telnet://{PC}:7070 >/dev/null 2>&1 &); done")
        bob.sleep(2)
        t.assertLessEqual(
            int(pc.succeed("systemctl list-units --plain --no-legend 'loquet-member-page@*' | wc -l")), 5
        )
        alice.succeed(get())
        bob.wait_until_succeeds(get(), timeout=60)

    with subtest("la coupure d'urgence la coupe, et elle finit avec l'ouverture"):
        run("lockdown")
        for machine in [alice, bob]:
            machine.fail(get())
        run("lockdown --lift", "open amis --for 8s")
        alice.wait_until_succeeds(get(), timeout=30)
        bob.wait_until_succeeds(get(), timeout=6)
        bob.sleep(9)
        bob.fail(get())
        alice.succeed(get())
        print(pc.succeed("systemd-analyze security --no-pager loquet-member-page@x.service || true"))
  '';
}
