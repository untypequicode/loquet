# Partager un fichier ou un dossier, vérifié avec de vrais téléchargements. alice et bob sont
# dans un groupe permanent qui ouvre une large plage de ports, et le pare-feu du système
# laisse entrer tout le monde sur ceux des partages : seul le destinataire doit y arriver.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses addresses6 keys;

  # Envoie des octets tels quels, là où curl corrigerait un chemin, et affiche la réponse.
  raw = ''
    import socket, sys

    host, port, request = sys.argv[1:]
    connection = socket.create_connection((host, int(port)), timeout=5)
    connection.sendall(request.encode().decode("unicode_escape").encode("latin-1"))
    while data := connection.recv(65536):
        sys.stdout.buffer.write(data)
  '';

  # Demande, puis ne lit jamais la réponse. Autant de fois que voulu.
  deaf = ''
    import socket, sys, time

    host, port, path, count = sys.argv[1:]
    opened = []
    for _ in range(int(count)):
        connection = socket.create_connection((host, int(port)), timeout=5)
        connection.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        opened.append(connection)
    print("prêt", flush=True)
    time.sleep(600)
  '';

  tools = { pkgs, ... }: {
    environment.systemPackages = [
      (pkgs.writeShellScriptBin "raw" ''
        exec ${lib.getExe pkgs.python3} ${pkgs.writeText "raw.py" raw} "$@"
      '')
      (pkgs.writeShellScriptBin "deaf" ''
        exec ${lib.getExe pkgs.python3} ${pkgs.writeText "deaf.py" deaf} "$@"
      '')
    ];
  };

  client = node: {
    imports = [
      node
      tools
    ];
    networking.firewall.trustedInterfaces = [ "wg0" ];
  };
in
{
  name = "loquet-share";

  nodes = network.nodes // {
    alice = client network.nodes.alice;
    bob = client network.nodes.bob;
    neighbor = client network.nodes.neighbor;

    pc =
      { pkgs, ... }:
      {
        imports = [
          network.nodes.pc
          (import ./echo.nix)
          tools
        ];
        networking.hostName = "mon-pc";
        # Tout ce qu'il faut pour qu'une erreur de Loquet se voie.
        networking.firewall.allowedTCPPortRanges = [
          {
            from = 8000;
            to = 8999;
          }
        ];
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
          groups.web = {
            link = "wg-friends";
            members.alice.devices.laptop.addresses = [
              addresses.alice
              addresses6.alice
            ];
            members.bob.devices.portable.addresses = [
              addresses.bob
              addresses6.bob
            ];
            incoming.tcp = [
              {
                from = 3000;
                to = 9999;
              }
            ];
          };
          services."Console".tcp = [ 8001 ];
          services."Console".sensitive = true;
        };
        environment.etc."wg-friends.key" = {
          text = keys.pc.private;
          mode = "0400";
        };
        # Une session toujours ouverte, comme sur un bureau.
        users.users.owner.linger = true;
        environment.systemPackages = [ pkgs.python3 ];
        virtualisation.diskSize = 3072;
      };
  };

  testScript = ''
    import json
    import shlex
    import time

    PC, PC6 = "${addresses.pc}", "${addresses6.pc}"
    LAN = "192.168.2.20"

    def loquet(args, user="owner", lang="fr_FR"):
        command = f"cd /home/owner; LANG={lang}.UTF-8 loquet {args} 2>&1"
        return f"su {user} -c {shlex.quote(command)}"

    def run(*commands, **options):
        for args in commands:
            output = pc.succeed(loquet(args, **options))
        return output

    def refused(args, explanation, code=1, **options):
        status, output = pc.execute(loquet(args, **options))
        t.assertEqual(status, code, output)
        t.assertIn(explanation, output)
        no_server()

    def shares():
        return json.loads(run("share list --json"))

    def servers():
        output = pc.succeed("systemctl --user --machine=owner@ list-units --plain --no-legend 'loquet-share-*'")
        return [line.split()[0] for line in output.splitlines()]

    def no_server():
        pc.wait_until_succeeds(
            "test -z \"$(systemctl --user --machine=owner@ list-units --plain --no-legend 'loquet-share-*')\"",
            timeout=20,
        )

    def share(args):
        """Le partage qui vient d'être fait, et ce que la commande affiche."""
        output = run(f"share {args}")
        return shares()[-1], output

    def curl(url, *options):
        return shlex.join(["curl", "-sfg", "--noproxy", "*", "-m", "5", *options, url])

    def base(port, host=PC):
        return f"http://{host}:{port}"

    def answers(machine, port, request, host=PC):
        return machine.succeed(shlex.join(["raw", host, str(port), request]))

    def status_of(machine, port, path, *headers, host=PC, method="GET"):
        lines = [f"{method} {path} HTTP/1.1", f"Host: {host}:{port}", "Connection: close", *headers]
        return int(answers(machine, port, "\\r\\n".join(lines) + "\\r\\n\\r\\n", host).split()[1])

    def is_closed(port):
        """Plus rien n'écoute, plus rien ne passe et systemd a tout oublié."""
        pc.wait_until_succeeds(f"! ss -Hlnt sport = :{port} | grep -q .", timeout=20)
        bob.fail(curl(base(port)))
        t.assertEqual(shares(), [])
        no_server()
        pc.wait_until_succeeds(f"! nft list table inet loquet | grep -q 'dport.*{port}'", timeout=20)

    def start_download(machine, url, rate="4M"):
        machine.execute("pkill curl; rm -f /tmp/part")
        machine.succeed(f"curl -sfg --limit-rate {rate} -o /tmp/part {url} >/dev/null 2>&1 & disown")
        machine.wait_until_succeeds("test $(stat -c %s /tmp/part) -gt 1000000", timeout=30)
        t.assertTrue(moves(machine))

    def goes_deaf(machine, port, path, count, host=PC):
        machine.succeed(f"rm -f /tmp/deaf; deaf {host} {port} {path} {count} > /tmp/deaf 2>&1 & disown")
        machine.wait_until_succeeds("grep prêt /tmp/deaf", timeout=60)

    def connections(port):
        return int(pc.succeed(f"ss -Hnt state established sport = :{port} | wc -l"))

    def unit_of(port):
        """Le service du partage sur ce port, et son programme."""
        pid = pc.succeed(f"ss -Hlntp sport = :{port}").split("pid=")[1].split(",")[0]
        return pc.succeed(f"cat /proc/{pid}/cgroup").strip().rsplit("/", 1)[1], pid

    def moves(machine):
        size = "stat -c %s /tmp/part"
        before = machine.succeed(size)
        machine.succeed("sleep 3")
        return machine.succeed(size) != before

    def is_cut(machine):
        """curl lit lentement : il écrit encore un peu de ce que sa machine avait déjà reçu."""
        machine.sleep(6)
        return not moves(machine)

    start_all()
    for machine in [server, alice, bob, neighbor, pc]:
        machine.wait_for_unit("multi-user.target")
    pc.wait_for_unit("user@1000.service")
    for machine in [alice, bob]:
        machine.wait_until_succeeds(curl(base(8080)), timeout=60)

    pc.succeed(
        "install -d -o owner /home/owner/photos/été /home/owner/photos/.git",
        "cd /home/owner; echo '<h1>Maquette</h1>é' > \"l'été à la mer.html\"",
        "cd /home/owner; echo secret | tee .env photos/.env photos/.git/config secret.txt",
        "cd /home/owner/photos; echo '<b>' > '<b>&\"a\".txt'; echo plage > été/plage.txt",
        "cd /home/owner/photos; ln -s ../secret.txt lien.txt; ln -s /etc etc; ln -s été dedans; mkfifo tube",
        "head -c 300000000 /dev/urandom > /home/owner/photos/film.mkv",
        "mkdir -p /srv /home/owner/site; echo accueil > /home/owner/site/index.html; echo 'a{}' > /home/owner/site/a.css",
        "ln -s photos /home/owner/album",
        "chown -hR owner /home/owner",
    )
    CHECKSUM = pc.succeed("sha256sum < /home/owner/photos/film.mkv")

    with subtest("un fichier, en une commande"):
        current, output = share("\"l'été à la mer.html\" --with bob")
        port = current["port"]
        t.assertEqual(port, 8000)
        name = "l%27%C3%A9t%C3%A9%20%C3%A0%20la%20mer.html"
        t.assertIn("« l'été à la mer.html » est partagé avec bob, encore 2 h :\n", output)
        t.assertIn(f"  {base(port)}/{name}\n", output)
        t.assertIn(f"  {base(port, f'[{PC6}]')}/{name}\n", output)
        t.assertIn(f"  {base(port, 'mon-pc')}/{name}  (si", output)
        t.assertTrue(7100 < current["seconds_left"] <= 7200)
        t.assertIn("sans ses images ni ses styles", output)
        for url in current["urls"]:
            t.assertEqual(bob.succeed(curl(url)), "<h1>Maquette</h1>é\n")
        # « / » y mène, et rien d'autre n'est là.
        t.assertIn("Maquette", bob.succeed(curl(base(port), "-L")))
        headers = bob.succeed(curl(current["urls"][0], "-I"))
        for header in [
            "Content-Type: text/html; charset=utf-8",
            "X-Content-Type-Options: nosniff",
            "Cross-Origin-Resource-Policy: same-origin",
        ]:
            t.assertIn(header, headers)
        t.assertNotIn("Access-Control", headers)
        for path in ["/secret.txt", "/photos/", "/.env", "/.."]:
            t.assertEqual(status_of(bob, port, path), 404)

    with subtest("le serveur ne tourne pas en root, et ne voit presque rien"):
        [unit] = servers()
        pid = pc.succeed(f"systemctl --user --machine=owner@ show -P MainPID {unit}").strip()
        t.assertEqual(pc.succeed(f"stat -c %U /proc/{pid}").strip(), "owner")
        t.assertIn("NoNewPrivs:\t1", pc.succeed(f"cat /proc/{pid}/status"))
        seen = pc.succeed(f"ls -A /proc/{pid}/root/ /proc/{pid}/root/run")
        for hidden in ["home", "etc", "var", "tmp", "user\n1000"]:
            t.assertNotIn(hidden, seen.split())
        pc.fail(f"ls /proc/{pid}/root/run/user/1000/bus")
        print(pc.succeed(f"systemd-analyze --user --machine=owner@ security {unit} --no-pager || true"))

    with subtest("personne d'autre n'y arrive, même avec une autorisation ou par le réseau local"):
        # alice joint bien les ports voisins, par le groupe permanent.
        alice.succeed(curl(base(8080)))
        for host in [PC, f"[{PC6}]"]:
            alice.fail(curl(base(port, host)))
        neighbor.succeed("ping -c1 -W2 ${network.pcLocalAddress}")
        for host in [LAN, PC]:
            neighbor.fail(curl(base(port, host)))
        # Sur ce PC, une explication, mais pas le fichier.
        t.assertEqual(status_of(pc, port, f"/{name}"), 403)
        pc.fail(curl(base(port, "127.0.0.1")))
        # Même sans pare-feu, le serveur les refuse lui-même.
        pc.succeed("nft insert rule inet loquet input tcp dport 8000 accept")
        pc.succeed("nft insert rule inet loquet output tcp sport 8000 accept")
        bob.succeed(curl(current["urls"][0]))
        alice.fail(curl(current["urls"][0]))
        neighbor.fail(curl(current["urls"][0]))
        pc.succeed("systemctl reload nftables")
        bob.succeed(curl(current["urls"][0]))

    with subtest("status, check et l'icône des autres commandes en parlent"):
        output = run("status")
        t.assertIn("Partages\n  1. /home/owner/l'été à la mer.html → bob, encore ", output)
        t.assertEqual(json.loads(run("status --json"))["shares"][0]["port"], port)
        t.assertIn("oui", run(f"check bob {port}").lower())
        refusal = pc.fail(loquet(f"check alice {port}"))
        t.assertIn("non", refusal.lower())
        t.assertIn("Shares\n", run("status", lang="en_US"))

    with subtest("un autre partage prend un autre port, sans toucher au premier"):
        folder, output = share("photos --with web --for 1h")
        t.assertNotIn("sans ses images", output)
        # 8001 est un accès sensible.
        t.assertEqual(folder["port"], 8002)
        for machine in [alice, bob]:
            machine.succeed(curl(base(8002)))
        alice.fail(curl(base(port)))
        output = pc.fail(loquet("share stop"))
        t.assertIn("Plusieurs partages", output)

    with subtest("un dossier : sa liste, dans la langue du navigateur"):
        page = bob.succeed(curl(base(8002), "-H", "Accept-Language: fr-FR,fr;q=0.9,en;q=0.5"))
        t.assertIn('lang="fr"', page)
        t.assertIn("300 Mo", page)
        t.assertIn('href="./%C3%A9t%C3%A9/"', page)
        t.assertIn('href="./%3Cb%3E%26%22a%22.txt"', page)
        t.assertIn("&lt;b&gt;&amp;&quot;a&quot;.txt", page)
        t.assertNotIn("<b>", page)
        for hidden in [".env", ".git", "lien", "etc", "tube", "dedans"]:
            t.assertNotIn(hidden, page)
        t.assertIn('lang="en"', bob.succeed(curl(base(8002))))
        t.assertIn("plage.txt", bob.succeed(curl(base(8002) + "/%C3%A9t%C3%A9", "-L")))
        t.assertEqual(bob.succeed(curl(base(8002) + "/%C3%A9t%C3%A9/plage.txt")), "plage\n")

    with subtest("rien ne sort du dossier, ni ne montre ce qui est caché"):
        for path in [
            "/../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt", "/%2e%2e%2fsecret.txt",
            "/été/../../secret.txt", "/x/../../secret.txt", "//etc/passwd", "/etc/passwd", "/etc/",
            "/lien.txt", "/dedans/plage.txt", "/.env", "/%2eenv", "/.git/config", "/.git/", "/tube",
            "/%252e%252e/secret.txt", "/..%5csecret.txt", "/film.mkv/", "/%00", "/film.mkv%00.txt",
        ]:
            answer = answers(bob, 8002, f"GET {path} HTTP/1.1\\r\\nHost: {PC}\\r\\nConnection: close\\r\\n\\r\\n")
            t.assertRegex(answer.split("\r\n")[0], "HTTP/1.1 (404|400) ", path)
            t.assertNotIn("secret\n", answer)
            t.assertNotIn("root:", answer)
        for wrong, status in [
            ("GET /\\r\\n\\r\\n", 400),
            ("GET / HTTP/1.1\\r\\n\\r\\n", 400),
            ("GET / HTTP/3.0\\r\\nHost: a\\r\\n\\r\\n", 505),
            ("X" * 20000 + "\\r\\n\\r\\n", 431),
            (f"DELETE /film.mkv HTTP/1.1\\r\\nHost: {PC}\\r\\nConnection: close\\r\\n\\r\\n", 405),
            (f"POST / HTTP/1.1\\r\\nHost: {PC}\\r\\nContent-Length: 3\\r\\n\\r\\nabc", 405),
            # Le nom de domaine d'un site piégé, qui mènerait à ce PC.
            ("GET / HTTP/1.1\\r\\nHost: piege.example\\r\\nConnection: close\\r\\n\\r\\n", 421),
        ]:
            t.assertEqual(int(answers(bob, 8002, wrong).split()[1]), status, wrong[:40])
        t.assertEqual(status_of(bob, 8002, "/", "Host: x"), 400)

    with subtest("des clients lents ou nombreux ne bloquent pas les autres"):
        # Les adresses d'un même membre comptent ensemble.
        for host in [PC, PC6]:
            bob.succeed(f"for i in $(seq 60); do (sleep 30 | raw {host} 8002 'GET / HT' >/dev/null 2>&1 &) ; done")
        # Le temps que toutes arrivent, et que celles de trop soient refusées. Bien moins que
        # les 10 s après lesquelles les autres sont coupées.
        counts = [connections(8002)]
        while not 20 <= counts[-1] <= 24 and len(counts) < 12:
            time.sleep(0.5)
            counts.append(connections(8002))
        t.assertTrue(20 <= counts[-1] <= 24, counts)
        alice.succeed(curl(base(8002)))
        bob.sleep(12)
        bob.wait_until_succeeds(curl(base(8002)), timeout=30)

    with subtest("un gros fichier arrive entier, sans être gardé en mémoire"):
        film = base(8002) + "/film.mkv"
        bob.succeed(f"curl -sf -o /tmp/film {film}", timeout=300)
        t.assertEqual(bob.succeed("sha256sum < /tmp/film"), CHECKSUM)
        _, pid = unit_of(8002)
        memory = int(pc.succeed(f"awk '/VmHWM/{{print $2}}' /proc/{pid}/status"))
        t.assertLess(memory, 32_000)

    with subtest("qui ne lit plus rien est coupé après une minute, mais pas un client lent"):
        start_download(alice, film, "60K")
        start = time.monotonic()
        goes_deaf(bob, 8002, "/film.mkv", 1)
        t.assertEqual(connections(8002), 2)
        pc.wait_until_succeeds("test $(ss -Hnt state established sport = :8002 | wc -l) = 1", timeout=100)
        t.assertTrue(55 < time.monotonic() - start < 80)
        bob.execute("pkill python3")
        alice.sleep(20)
        t.assertTrue(moves(alice))
        alice.execute("pkill curl")

    with subtest("un dossier fait pour remplir la mémoire n'arrête pas le serveur"):
        pc.succeed(
            "mkdir /home/owner/photos/longs",
            "cd /home/owner/photos/longs; python3 -c 'for i in range(10500): open(str(i).zfill(5) + chr(34) * 245, \"w\")'",
        )
        unit, pid = unit_of(8002)
        for machine in [alice, bob]:
            goes_deaf(machine, 8002, "/longs/", 24)
        pc.sleep(20)
        t.assertEqual(connections(8002), 48)
        show = f"systemctl --user --machine=owner@ show -P {{}} {unit}"
        print("MESURE mémoire : " + pc.succeed(show.format("MemoryPeak")))
        t.assertGreater(int(pc.succeed(show.format("MemoryPeak"))), 10_000_000)
        t.assertEqual(pc.succeed(show.format("MemorySwapMax")).strip(), "0")
        for machine in [alice, bob]:
            machine.execute("pkill python3")
        page = alice.succeed(curl(base(8002) + "/longs/", "-H", "Accept-Language: fr", "-m", "30"))
        t.assertLess(len(page), 1_100_000)
        t.assertRegex(page, r"les \d+ premiers éléments sur 10500")
        t.assertEqual(unit_of(8002), (unit, pid))
        pc.succeed("rm -r /home/owner/photos/longs")

    with subtest("un téléchargement interrompu reprend où il en était"):
        bob.succeed("head -c 200000000 /tmp/film > /tmp/half")
        output = bob.succeed(f"curl -sf -C - -w '%{{http_code}} %{{size_download}}' -o /tmp/half {film}")
        t.assertEqual(output, "206 100000000")
        t.assertEqual(bob.succeed("sha256sum < /tmp/half"), CHECKSUM)
        part = bob.succeed(curl(film, "-r", "0-9", "-D", "-", "-o", "/tmp/ten"))
        t.assertIn("Content-Range: bytes 0-9/300000000", part)
        bob.succeed("cmp -n 10 /tmp/ten /tmp/film && test $(stat -c %s /tmp/ten) = 10")
        t.assertEqual(status_of(bob, 8002, "/film.mkv", "Range: bytes=300000000-"), 416)
        # Le navigateur a déjà la bonne version.
        headers = bob.succeed(curl(film, "-I"))
        [tag] = [line.split(": ")[1].strip() for line in headers.splitlines() if line.startswith("ETag")]
        t.assertEqual(status_of(bob, 8002, "/film.mkv", f'If-None-Match: {tag}'.replace('"', '\\x22')), 304)

    with subtest("arrêter un partage coupe un téléchargement en cours, et lui seul"):
        start_download(bob, film)
        start_download(alice, film)
        run("share stop l\\'été\\ à\\ la\\ mer.html")
        t.assertTrue(moves(bob))
        run("share stop photos")
        t.assertTrue(is_cut(bob))
        t.assertTrue(is_cut(alice))
        is_closed(8002)
        is_closed(8000)
        # Le groupe permanent, lui, marche encore.
        bob.succeed(curl(base(8080)))

    with subtest("un dossier avec un index.html le montre"):
        site, _ = share("site --with bob")
        t.assertEqual(site["port"], 8000)
        t.assertEqual(bob.succeed(curl(base(8000))), "accueil\n")
        t.assertIn("text/css; charset=utf-8", bob.succeed(curl(base(8000) + "/a.css", "-I")))

    with subtest("prolonger, puis laisser finir : le téléchargement est coupé à l'heure"):
        run("share stop site")
        film = base(8000) + "/film.mkv"
        share("photos --with bob --for 10s")
        run("share extend --for 15s")
        start_download(bob, film, "2M")
        t.assertTrue(8 < shares()[0]["seconds_left"] <= 25)
        pc.sleep(8)
        t.assertTrue(moves(bob))
        pc.sleep(12)
        t.assertTrue(is_cut(bob))
        is_closed(8000)

    with subtest("l'heure de fin tient même si le serveur et loquetd ne font rien"):
        share("photos --with bob --for 25s")
        start_download(bob, film, "2M")
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        pc.succeed("pkill -STOP -f share-server")
        pc.sleep(25)
        t.assertTrue(is_cut(bob))
        bob.fail(curl(base(8000)))
        pc.succeed("pkill -CONT -f share-server")
        pc.succeed("systemctl start loquetd.socket")
        is_closed(8000)

    with subtest("un serveur gelé n'est plus joint après l'arrêt, même avec une autorisation"):
        share("photos --with bob")
        start_download(bob, film)
        pc.succeed("pkill -STOP -f share-server")
        run("share stop")
        t.assertEqual(shares(), [])
        pc.succeed("ss -Hlnt sport = :8000 | grep -q .")
        for machine in [alice, bob]:
            machine.fail(curl(base(8000)))
        t.assertIn("tcp dport 8000 drop", pc.succeed("nft list chain inet loquet shares_in"))
        pc.succeed("pkill -CONT -f share-server")
        is_closed(8000)

    with subtest("un serveur tué ferme l'accès, sans laisser son port à un autre programme"):
        share("photos --with bob")
        pc.succeed(
            "cat > /tmp/inherit.py <<'EOF'\n"
            "import socket, subprocess\n"
            "while True:\n"
            "    thief = socket.socket()\n"
            "    thief.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "    try:\n"
            "        thief.bind(('${addresses.pc}', 8000))\n"
            "        thief.listen()\n"
            "    except OSError:\n"
            "        continue\n"
            "    command = ['nft', 'list', 'chain', 'inet', 'loquet', 'shares_in']\n"
            "    rules = subprocess.run(command, capture_output=True, text=True).stdout\n"
            "    open('/tmp/inherited', 'w').write(rules)\n"
            "    break\n"
            "EOF"
        )
        pc.succeed("python3 /tmp/inherit.py >&2 & disown")
        pc.sleep(2)
        pc.fail("test -e /tmp/inherited")
        pc.succeed("pkill -KILL -f share-server")
        pc.wait_until_succeeds("test -s /tmp/inherited", timeout=30)
        t.assertNotIn("8000", pc.succeed("cat /tmp/inherited"))
        is_closed(8000)

    with subtest("pendant une coupure d'urgence, seul l'accès est coupé"):
        share("photos --with bob")
        start_download(bob, film)
        run("lockdown")
        t.assertTrue(is_cut(bob))
        bob.fail(curl(base(8000)))
        t.assertFalse(shares()[0]["active"])
        t.assertIn("coupé", run("share list"))
        pc.succeed("ss -Hlnt sport = :8000 | grep -q .")
        t.assertIn("Coupure d'urgence", pc.fail(loquet("share site --with bob")))
        t.assertIn("Coupure d'urgence", pc.fail(loquet("share extend")))
        run("lockdown --lift", user="root")
        bob.wait_until_succeeds(curl(base(8000)), timeout=30)
        run("lockdown")
        run("share stop")
        run("lockdown --lift", user="root")
        is_closed(8000)

    with subtest("retirer un membre, ou fermer son groupe, arrête le partage"):
        run("group add amis", "member add amis carl", "device add carl pc 10.90.0.77", user="root")
        run("member add amis bob", "device add bob portable ${addresses.bob}", user="root")
        share("site --with amis")
        run("group rename amis copains")
        t.assertEqual(shares()[0]["with"], {"group": "copains"})
        bob.succeed(curl(base(8000)))
        alice.fail(curl(base(8000)))
        t.assertIn("tout le groupe « copains »", pc.fail(loquet("close copains --member bob")))
        # Un groupe permanent du même membre ne lui rend pas le port d'un partage.
        run("member remove copains bob")
        bob.fail(curl(base(8000)))
        run("close copains")
        is_closed(8000)
        share("site --with carl")
        run("member remove copains carl")
        is_closed(8000)
        run("group add un", "member add un web", "device add web pc 10.90.0.78", user="root")
        refused("share site --with web", "à la fois un membre et un groupe")

    with subtest("ce qui ne doit pas être partagé est refusé, avec une explication"):
        for path in ["/", "/home", "/home/owner", "../owner", "~"]:
            refused(f"share {path} --with bob", "ni un dossier personnel entier")
        refused("share /home/stranger --with bob", "ni un dossier personnel entier")
        # Le même dossier par un autre chemin.
        pc.succeed("mkdir -p /persist/home/owner; mount --bind /home/owner /persist/home/owner")
        for path in ["/persist/home/owner", "/persist/home", "/persist"]:
            refused(f"share {path} --with bob", "ni un dossier personnel entier")
        pc.succeed("umount /persist/home/owner; install -d -o owner /persist/copie/.gnupg")
        refused("share /persist/copie --with bob", "contient « .gnupg »")
        pc.succeed("install -d -o owner /home/owner/.ssh; ln -s .ssh /home/owner/clés")
        for path in [".env", ".ssh", "clés", "photos/.git"]:
            refused(f"share {path} --with bob", "rien de caché")
        for path in ["/etc", "/etc/passwd", "/var/lib", "/run/loquet", "/proc/1"]:
            refused(f"share {path} --with bob", "dossiers du système")
        refused("share rien --with bob", "Il n'y a rien ici : rien")
        refused("share photos/tube --with bob", "ni un fichier, ni un dossier")
        refused("share site --with personne", "Aucun membre, groupe ni PC")
        refused("share site --with mes-pc", "aucun de leurs appareils")
        refused("share site", "Dis avec qui partager", code=2)
        refused("share site --with bob --member bob", "Argument inattendu", code=2)
        refused("share site --with bob --for 0h", "Durée invalide", code=2)
        refused("share site --with bob", "jamais en root", user="root")
        refused("share stop", "Aucun partage en cours")
        refused("share stop 99", "Aucun partage « 99 »")
        refused("share /srv --with bob", "services.loquet.users", user="stranger")

    with subtest("un projet se partage, même avec un dossier de réglages"):
        pc.succeed("install -d -o owner /home/owner/projet/.config; echo oui > /home/owner/projet/a.txt")
        refused("share projet --with bob", "contient « .config »")
        pc.succeed("install -d -o owner /home/owner/projet/.git; echo non > /home/owner/projet/.config/b")
        share("projet --with bob")
        t.assertEqual(bob.succeed(curl(base(8000) + "/a.txt")), "oui\n")
        t.assertEqual(status_of(bob, 8000, "/.config/b"), 404)
        run("share stop")
        t.assertRegex(run("--version"), r"^loquet \d+\.\d+\.\d+\n$")

    with subtest("un lien symbolique choisi exprès est suivi une fois, et montré"):
        _, output = share("album --with bob")
        t.assertIn("C'était un lien vers /home/owner/photos", output)
        bob.succeed(curl(base(8000) + "/%C3%A9t%C3%A9/plage.txt"))
        run("share stop")

    with subtest("un fichier nommé comme une commande se partage quand même"):
        pc.succeed("echo ok > /home/owner/list")
        current, _ = share("list --with bob")
        t.assertEqual(bob.succeed(curl(current["urls"][0])), "ok\n")
        run("share stop")

    with subtest("un port déjà pris est évité, et seul le compte qui écoute peut l'ouvrir"):
        # Le partage précédent rend son port juste après l'arrêt.
        pc.wait_until_fails("ss -Hlnt sport = :8000 | grep -q .")
        pc.succeed("python3 -m http.server 8000 --bind ${addresses.pc} --directory /root >&2 & disown")
        pc.wait_until_succeeds("ss -Hlnt sport = :8000 | grep -q .")
        current, _ = share("site --with bob")
        t.assertEqual(current["port"], 8002)
        run("share stop")
        ask = {"share": {"with": {"member": "bob"}, "path": "/x", "is_folder": False, "port": 8000, "addresses": [PC], "seconds": 60}}
        for port, expected in [(8000, "port_taken"), (22, "port_taken"), (8001, "port_taken"), (8500, "port_taken")]:
            ask["share"]["port"] = port
            line = shlex.quote(json.dumps(ask))
            answer = pc.succeed(
                f"su owner -c {shlex.quote(f'echo {line} | ')}'socat -t5 - UNIX:/run/loquet/loquetd.sock'"
            )
            t.assertIn(expected, answer)
        pc.succeed("pkill -f http.server")

    with subtest("fermer le terminal n'arrête rien, fermer la session si"):
        share("photos --with bob")
        t.assertEqual(len(servers()), 1)
        pc.succeed("systemctl stop user@1000.service")
        t.assertEqual(shares(), [])
        bob.fail(curl(base(8000)))
        pc.succeed("systemctl start user@1000.service")
        t.assertEqual(servers(), [])

    with subtest("après un redémarrage, le partage est terminé"):
        share("photos --with bob")
        bob.succeed(curl(base(8000)))
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("user@1000.service")
        bob.wait_until_succeeds(curl(base(8080)), timeout=60)
        t.assertEqual(shares(), [])
        t.assertEqual(servers(), [])
        bob.fail(curl(base(8000)))
  '';
}
