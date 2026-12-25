# Un partage avec Mes PC et avec l'appareil Tailscale d'un membre. laptop est du même compte
# que le PC, friend est d'un autre compte. Le serveur seul décide pour Mes PC, où tout est
# ouvert.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) serverAddress wireguard;

  tailscale = import ./headscale.nix { inherit serverAddress; };
  inherit (tailscale) open;
in
{
  name = "loquet-share-tailscale";

  nodes = {
    server.imports = [
      network.nodes.server
      tailscale.server
    ];

    laptop = open network.nodes.alice;
    friend = open network.nodes.bob;
    desktop = open (network.publicInterface "192.168.1.50");

    pc = { pkgs, ... }: {
      imports = [
        network.nodes.pc
        tailscale.onTailscale
      ];
      environment.systemPackages = [ pkgs.python3 ];
      services.loquet.links.wg-friends = {
        addresses = [ wireguard.addresses.pc ];
        # Une clé de test : un vrai secret n'irait pas dans le Nix store.
        privateKeyFile = "/etc/wg-friends.key";
        server = {
          publicKey = wireguard.keys.server.public;
          inherit (wireguard) endpoint;
        };
      };
      environment.etc."wg-friends.key" = {
        text = wireguard.keys.pc.private;
        mode = "0400";
      };
      users.users.owner.linger = true;
    };
  };

  testScript = tailscale.helpers + ''
    def loquet(args, user="owner"):
        return f"su {user} -c 'cd /home/owner; LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="owner"):
        return [pc.succeed(loquet(args, user)) for args in commands][-1]

    def shares():
        return json.loads(run("share list --json"))

    def get(url):
        return f"curl -sfg --noproxy '*' -m 5 {url}"

    def is_closed(url):
        for machine in [laptop, friend]:
            machine.fail(get(url))
        pc.wait_until_succeeds("! ss -Hlnt sport = :8000 | grep -q .", timeout=20)
        t.assertEqual(shares(), [])

    start_headscale(["owner", "bob"], [laptop, friend, desktop, pc])
    pc.wait_for_unit("user@1000.service")
    PC = join(pc, "owner")
    LAPTOP = join(laptop, "owner")
    join(desktop, "owner")
    FRIEND = join(friend, "bob")
    for machine in [laptop, friend, desktop]:
        tunnel_works(machine, PC[0])
    pc.wait_until_succeeds("loquet status | grep laptop", timeout=30)
    pc.wait_until_succeeds("loquet status --json | grep shared_devices", timeout=30)
    pc.succeed(
        "echo page > /home/owner/page.html",
        "head -c 200000000 /dev/urandom > /home/owner/film.mkv",
        "chown owner /home/owner/*",
    )

    with subtest("avec Mes PC : le serveur refuse tous les autres"):
        output = run("share page.html --with mes-pc")
        t.assertIn("partagé avec Mes PC", output)
        [share] = shares()
        t.assertEqual(share["with"], "own_devices")
        t.assertEqual(sorted(share["addresses"]), sorted(bare(address) for address in PC))
        for url in share["urls"]:
            t.assertEqual(laptop.wait_until_succeeds(get(url), timeout=30), "page\n")
            friend.fail(get(url))
        # Par un nom, que le cadre de test mènerait à l'autre réseau.
        t.assertEqual(share["by_name"], "http://pc:8000/page.html")
        laptop.succeed(get(share["by_name"]) + f" --resolve pc:8000:{bare(PC[0])}")

    with subtest("la coupure d'urgence ne touche pas Mes PC"):
        run("lockdown")
        laptop.succeed(get(share["urls"][0]))
        t.assertTrue(shares()[0]["active"])
        run("share extend")
        run("lockdown --lift", user="root")
        run("share stop")
        is_closed(share["urls"][0])

    with subtest("avec un seul de Mes PC : pas les autres"):
        pc.wait_until_succeeds("loquet status | grep desktop", timeout=30)
        output = run("share page.html --with Laptop")
        t.assertIn("partagé avec laptop", output)
        [share] = shares()
        t.assertEqual(share["with"], {"own_device": "laptop"})
        t.assertEqual([reader["name"] for reader in share["readers"]], ["laptop"])
        for url in share["urls"]:
            t.assertEqual(laptop.wait_until_succeeds(get(url), timeout=30), "page\n")
            for other in [desktop, friend]:
                other.fail(get(url))
        run("lockdown")
        laptop.succeed(get(share["urls"][0]))
        desktop.fail(get(share["urls"][0]))
        run("lockdown --lift", user="root")
        run("share stop")
        is_closed(share["urls"][0])

    with subtest("une adresse arrivée pendant le partage n'est ouverte qu'une fois servie"):
        run("group add amis", "member add amis bob", "device add bob portable ${wireguard.addresses.bob}", user="root")
        run("share page.html --with bob")
        BY_WIREGUARD = "${wireguard.addresses.pc}"
        t.assertEqual(shares()[0]["addresses"], [BY_WIREGUARD])
        friend.wait_until_succeeds(get(shares()[0]["urls"][0]), timeout=60)
        # Le programme d'un autre compte y est déjà.
        pc.succeed(
            f"su stranger -c 'cd /srv; python3 -m http.server 8000 --bind {PC[0]} >/dev/null 2>&1 & disown'"
        )
        pc.wait_until_succeeds("test $(ss -Hlnt sport = :8000 | wc -l) = 2", timeout=20)
        run("device attach bob portable friend", user="root")
        friend.wait_until_succeeds(get(f"http://{PC[1]}:8000/page.html"), timeout=30)
        [share] = shares()
        t.assertEqual(share["addresses"], [BY_WIREGUARD, bare(PC[1])])
        t.assertEqual(share["to_serve"], [PC[0]])
        t.assertNotIn(PC[0], run("share list"))
        friend.fail(get(f"http://{PC[0]}:8000/"))
        pc.succeed(f"journalctl --no-pager | grep 'loquet.*{PC[0]}: Address already in use'")
        # Il part : le serveur prend la place au prochain changement.
        pc.succeed("pkill -u stranger python3", "systemctl start loquet-refresh.service")
        friend.wait_until_succeeds(get(f"http://{PC[0]}:8000/page.html"), timeout=30)
        t.assertNotIn("to_serve", shares()[0])
        # systemd garde aussi les ports pris en route.
        unit = pc.succeed(
            "systemctl --user --machine=owner@ list-units --plain --no-legend 'loquet-share-*'"
        ).split()[0]
        kept = pc.succeed(f"systemctl --user --machine=owner@ show -P NFileDescriptorStore {unit}")
        t.assertEqual(kept.strip(), "3")
        # Personne d'autre ne peut se faire passer pour ce serveur.
        ask = json.dumps({"share_serve": {"number": share["number"], "addresses": [PC[0]]}})
        pc.succeed(f"cat > /tmp/ask << 'FIN'\n{ask}\nFIN")
        answer = pc.succeed("su owner -c 'socat -t5 - UNIX:/run/loquet/loquetd.sock < /tmp/ask'")
        t.assertIn("unknown_share", answer)
        run("share stop")
        is_closed(share["urls"][0])
        run("device remove bob portable ${wireguard.addresses.bob}", user="root")

    with subtest("avec un membre joint par Tailscale, et avec lui seul"):
        run("share page.html --with bob")
        [share] = shares()
        for url in share["urls"]:
            t.assertEqual(friend.wait_until_succeeds(get(url), timeout=30), "page\n")
            # Mes PC joint tous les ports de ce PC, mais pas ce qui n'est pas pour lui.
            laptop.fail(get(url))
            laptop.succeed(f"nc -z -w 3 {bare(PC[0])} 8000")

    with subtest("parmi les noms de Tailscale, seul celui de ce PC est accepté"):
        name = json.loads(pc.succeed("tailscale status --json"))["Self"]["DNSName"].rstrip(".")
        url = share["urls"][0]
        friend.succeed(get(url) + f" -H 'Host: {name}:8000'")
        for other in ["piege." + name.split(".", 1)[1], "piege.tail1.ts.net"]:
            friend.fail(get(url) + f" -H 'Host: {other}:8000'")

    with subtest("sans nouvelles de Tailscale, le partage est bloqué, puis revient"):
        pc.succeed("systemctl stop loquet-own-devices.service")
        friend.fail(get(share["urls"][0]))
        t.assertEqual(shares()[0]["readers"], [])
        pc.succeed("systemctl start loquet-own-devices.service")
        friend.wait_until_succeeds(get(share["urls"][0]), timeout=30)
        run("share stop")
        is_closed(share["urls"][0])

    with subtest("à la fin, un téléchargement en cours est coupé, même avec Mes PC"):
        for who, machine in [("mes-pc", laptop), ("bob", friend)]:
            run(f"share film.mkv --with {who} --for 25s")
            [share] = shares()
            machine.succeed(f"curl -sfg --limit-rate 2M -o /tmp/film {share['urls'][0]} >/dev/null 2>&1 & disown")
            machine.wait_until_succeeds("test $(stat -c %s /tmp/film) -gt 1000000", timeout=20)
            pc.sleep(26)
            size = machine.succeed("stat -c %s /tmp/film")
            machine.succeed("sleep 3")
            t.assertEqual(machine.succeed("stat -c %s /tmp/film"), size)
            is_closed(share["urls"][0])
  '';
}
