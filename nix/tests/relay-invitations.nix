# Inviter par un relais, de la première invitation au retrait, sans écrire aucun fichier. Le
# tout avec de vrais PC derrière des box, et l'image du relais.
{
  lib,
  loquetModule,
  relayImage,
}:

let
  relayNetwork = import ./relay-network.nix { inherit lib relayImage; };
  inherit (relayNetwork) relayAddress static;

  computer = vlan: address: {
    imports = [
      loquetModule
      (import ./echo.nix)
      (static "eth1" address)
    ];
    virtualisation.vlans = [ vlan ];
    networking = {
      primaryIPAddress = lib.mkForce address;
      defaultGateway = "192.168.${toString vlan}.1";
    };
    i18n.defaultLocale = "fr_FR.UTF-8";
    services.loquet = {
      enable = true;
      users = [ "owner" ];
    };
    users.users.owner = {
      isNormalUser = true;
      linger = true;
    };
  };
in
{
  name = "loquet-relay-invitations";

  nodes = {
    inherit (relayNetwork.nodes) boxa boxb relay;
    pc = { pkgs, ... }: {
      imports = [ (computer 1 "192.168.1.20") ];
      environment.systemPackages = with pkgs; [
        python3
        tmux
        wireguard-tools
        zbar
      ];
    };
    alice = computer 2 "192.168.2.30";
    bob = { pkgs, ... }: {
      imports = [ (computer 2 "192.168.2.40") ];
      environment.systemPackages = [ pkgs.wireguard-tools ];
    };
    carl = computer 1 "192.168.1.50";
    # Sans Loquet, seulement WireGuard.
    phone = { pkgs, ... }: {
      imports = [ (static "eth1" "192.168.2.60") ];
      virtualisation.vlans = [ 2 ];
      networking = {
        primaryIPAddress = lib.mkForce "192.168.2.60";
        defaultGateway = "192.168.2.1";
        wireguard.enable = true;
      };
      environment.systemPackages = [ pkgs.wireguard-tools ];
    };
  };

  testScript = ''
    import json

    pcs = [pc, alice, bob, carl]
    codes = []

    def compose(args):
        return f"cd /etc/relay && docker compose {args}"

    def admin(args):
        return relay.succeed(compose(f"exec -T loquet-relay loquet-relay {args} 2>/dev/null"))

    def loquet(args, user="root"):
        return f"su {user} -c 'cd /tmp; LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(machine, *commands, user="root"):
        for args in commands:
            output = machine.succeed(loquet(args, user))
        return output

    def refused(machine, args, explanation, user="root"):
        status, output = machine.execute(loquet(args, user))
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)

    def code_in(output):
        code = next(word for word in output.split() if word.startswith("loquet1-"))
        codes.append(code)
        return code

    def invite(machine, member, options=""):
        return code_in(run(machine, f"relay invite {member} {options}"))

    def status(machine):
        return json.loads(machine.succeed("loquet status --json"))

    def address_of(machine, member):
        for group in status(machine)["groups"]:
            for known in group["members"]:
                if known["name"] == member and known["devices"]:
                    return known["devices"][0]["addresses"][0]
        return None

    def http(host, port=80):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def sync_stops(machine):
        """Plus rien à demander : le service s'arrête, et le lien aussi."""
        machine.wait_until_succeeds(
            "test \"$(systemctl show -P ActiveState loquet-relay-sync)\" = inactive", timeout=40
        )
        machine.fail("test -e /var/lib/loquet/relay-pending")

    def pairs():
        return sum(line.startswith("  sees") for line in admin("show").splitlines()) // 2

    start_all()
    for machine in [boxa, boxb, relay, phone, *pcs]:
        machine.wait_for_unit("multi-user.target")
    relay.wait_for_unit("docker.service")
    relay.succeed("docker load < /etc/loquet-relay.tar.gz", compose("up -d --no-build --wait"))

    with subtest("le relais donne un code pour un premier PC, qui l'administre"):
        # Sans `compose`, qui cherche Internet quand la commande échoue.
        _, output = relay.execute("docker exec relay-loquet-relay-1 loquet-relay invite 2>&1")
        t.assertIn("LOQUET_RELAY_ENDPOINT", output)
        first = code_in(admin("invite ${relayAddress}"))
        refused(pc, "relay invite alice", "aucun relais")
        output = run(pc, f"relay join {first}", user="owner")
        t.assertIn("sur le relais, par le lien « lq-relais »", output)
        t.assertIn("Tu peux inviter", output)
        t.assertIn("tu l'administres", run(pc, "relay list", user="owner"))
        t.assertIn(", relais", run(pc, "link list"))
        t.assertIn("can invite", admin("show"))

    with subtest("rien ne tourne quand il n'y a rien à demander"):
        sync_stops(pc)
        pc.wait_until_fails("ip link show dev lq-relais", timeout=30)

    with subtest("un code ne sert qu'une fois, et le lien inutile disparaît"):
        refused(alice, f"relay join {first}", "ne vaut plus rien")
        t.assertIn("Aucun lien", run(alice, "link list"))
        alice.wait_until_fails("ip link show dev lq-relais", timeout=30)
        alice.fail("ls /var/lib/loquet/links/*.cred")

    with subtest("inviter demande le mot de passe, et ne montre le code qu'à celui qui invite"):
        refused(pc, "relay invite alice", "Mot de passe non donné", user="owner")
        t.assertIsNone(address_of(pc, "alice"))
        code = invite(pc, "alice")
        listed = run(pc, "relay list", user="owner")
        t.assertIn("alice: invité", listed)
        t.assertNotIn("loquet1-", listed)

    with subtest("un code abîmé est refusé avant tout"):
        for damaged in [code[:-3], code.replace("loquet1-", "loquet2-"), code[:40] + "AAAA" + code[44:]]:
            refused(alice, f"relay join {damaged}", "pas un code d'invitation")
        refused(pc, f"relay join {code}", "vient de ce PC")

    with subtest("répondre demande aussi le mot de passe, car l'invitant devient un membre"):
        refused(alice, f"relay join {code}", "Mot de passe non donné", user="owner")
        t.assertIn("Aucun lien", run(alice, "link list"))
        output = run(alice, f"relay join {code}")
        t.assertIn("« relais-pc » est maintenant un membre", output)
        t.assertNotIn("Tu peux inviter", output)

    with subtest("chacun a l'autre, sans que rien ne soit ouvert"):
        pc.wait_until_succeeds("loquet relay list | grep 'alice: alice-pc'", timeout=30)
        PC, ALICE = address_of(alice, "relais-pc"), address_of(pc, "alice")
        t.assertEqual(PC, pc.succeed("loquet link list").split("(")[1].split(",")[0])
        for machine in [pc, alice]:
            t.assertFalse(any(group["active"] for group in status(machine)["groups"]))
        t.assertEqual(pairs(), 1)
        run(pc, "open relais")
        run(alice, "open relais")
        alice.wait_until_succeeds(f"ping -c1 -W2 {PC}", timeout=60)
        alice.fail(http(PC))
        pc.fail(http(ALICE))

    with subtest("ce que chacun autorise passe, et rien d'autre"):
        run(pc, "permission add relais in tcp 80")
        alice.wait_until_succeeds(http(PC), timeout=30)
        alice.succeed(http("relais-pc"))
        alice.fail(http(PC, 3500))
        pc.fail(http(ALICE))
        refused(pc, "link remove lq-relais", "alice")

    with subtest("le relais n'a accès à rien, et seul loquetd lui parle"):
        control = pc.succeed("wg show lq-relais allowed-ips").splitlines()
        control = next(l.split("\t")[1] for l in control if l.endswith(".0.1/32")).split("/")[0]
        pc.fail(f"su owner -c 'echo hello | socat -t1 - UDP:{control}:51877'")
        pc.fail(http(control))
        rules = pc.succeed("nft list chain inet loquet openings_in")
        t.assertNotIn("original", "".join(l for l in rules.splitlines() if control in l))

    with subtest("un partage passe par le relais, avec un groupe fermé"):
        run(pc, "close relais")
        pc.succeed("echo page > /home/owner/page.html")
        output = run(pc, "share /home/owner/page.html --with alice", user="owner")
        t.assertIn(f"http://{PC}:8000/page.html", output)
        for host in [PC, "relais-pc"]:
            alice.wait_until_succeeds(http(host, 8000) + "page.html", timeout=60)
        alice.fail(http(PC))
        run(pc, "share stop", user="owner")
        alice.fail(http(PC, 8000) + "page.html")
        run(pc, "open relais")
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("un utilisateur de Loquet ne peut pas parler au nom du relais"):
        for request in ['"relay_work"', '{"relay_answer":{"link":"lq-relais","ask":"Next","answer":{"Next":null}}}']:
            pc.succeed(f"echo '{request}' > /tmp/request")
            answer = pc.succeed(
                "su owner -c 'socat -t5 - UNIX-CONNECT:/run/loquet/loquetd.sock < /tmp/request'"
            )
            t.assertIn("not_authorized", answer)

    with subtest("une invitation expirée ne marche plus, même si l'autre PC retarde"):
        code = invite(pc, "carl", "--for 20s")
        pc.sleep(21)
        refused(carl, f"relay join {code}", "a expiré")
        carl.succeed("systemctl stop systemd-timesyncd || true", "date -s '-1 hour'")
        refused(carl, f"relay join {code}", "ne vaut plus rien")
        carl.succeed("date -s '+1 hour'")
        # Le membre créé pour elle est parti aussi.
        pc.wait_until_fails("loquet status | grep carl", timeout=60)

    with subtest("une invitation annulée ne marche plus"):
        code = invite(pc, "carl")
        run(pc, "relay cancel carl")
        pc.fail("loquet status | grep carl")
        refused(pc, "relay cancel carl", "Aucune invitation")
        sync_stops(pc)
        refused(carl, f"relay join {code}", "ne vaut plus rien")

    with subtest("l'invitant peut être éteint : la demande attend, même si le relais redémarre"):
        code = invite(pc, "carl", "--group amis")
        pc.shutdown()
        output = run(carl, f"relay join {code} --member ethan")
        t.assertIn("sans doute éteint", output)
        t.assertIn("ethan: t'a invité", run(carl, "relay list"))
        t.assertIsNone(address_of(carl, "ethan"))
        relay.succeed(compose("restart"))
        pc.start()
        pc.wait_for_unit("multi-user.target")
        carl.wait_until_succeeds("loquet relay list | grep 'ethan: ethan-pc'", timeout=120)
        t.assertIsNotNone(address_of(pc, "carl"))
        run(pc, "permission add amis in tcp 80", "open amis")
        run(carl, "open relais")
        carl.wait_until_succeeds(http(PC), timeout=60)
        # Seulement ceux d'une même paire.
        carl.fail(f"ping -c1 -W2 {ALICE}")

    with subtest("un relais piraté ne peut pas remplacer la clé d'un ami"):
        code = invite(pc, "bob")
        # Le temps que la demande de bob attende sur le relais.
        pc.succeed("systemctl stop loquet-relay-sync.path loquet-relay-sync.service")
        run(bob, f"relay join {code}")
        state = "/var/lib/docker/volumes/relay_relay_data/_data/state.json"
        relay.succeed(compose("stop"))
        saved = json.loads(relay.succeed(f"cat {state}"))
        waiting = [i for i in saved["invitations"].values() if i["guest"] and not i["guest"]["accepted"]]
        t.assertEqual(len(waiting), 1)
        intruder = bob.succeed("wg genkey | wg pubkey").strip()
        content = json.dumps(saved).replace(waiting[0]["guest"]["key"], intruder)
        t.assertIn(intruder, content)
        relay.succeed(f"cat > {state} << 'FIN'\n{content}\nFIN")
        relay.succeed(compose("start"))
        pc.succeed("systemctl start loquet-relay-sync.path")
        pc.wait_until_succeeds("journalctl -u loquetd | grep Tampered", timeout=60)
        t.assertIsNone(address_of(pc, "bob"))
        pc.fail(f"wg show lq-relais | grep -F '{intruder}'")
        t.assertNotIn(intruder, admin("show"))
        bob.wait_until_succeeds("loquet relay list | grep 'Aucun relais'", timeout=120)

    with subtest("sans administrer le relais, on n'invite que ceux qui y sont déjà"):
        output = run(alice, "relay invite bob")
        t.assertIn("que pour quelqu'un qui y est déjà", output)
        refused(bob, f"relay join {code_in(output)}", "un PC déjà sur ce relais")
        run(alice, "relay cancel bob")
        code = invite(alice, "carl")
        output = run(carl, f"relay join {code}")
        t.assertIn("« relais-alice » est maintenant un membre", output)
        # Le même lien et la même clé.
        t.assertEqual(run(carl, "link list").count("lq-"), 1)
        alice.wait_until_succeeds("loquet relay list | grep 'carl: carl-pc'", timeout=30)
        t.assertEqual(pairs(), 3)
        CARL = address_of(alice, "carl")
        t.assertEqual(CARL, address_of(pc, "carl"))
        run(carl, "open relais")
        run(alice, "open relais")
        carl.wait_until_succeeds(f"ping -c1 -W2 {ALICE}", timeout=60)

    with subtest("retirer un membre le retire du relais, même s'il ne répond pas tout de suite"):
        relay.succeed(compose("stop"))
        output = run(pc, "member remove amis carl")
        t.assertIn("aussi retiré du relais", output)
        t.assertNotIn("serveur WireGuard", output)
        carl.fail(http(PC))
        t.assertIn("doit encore oublier : 1", run(pc, "relay list"))
        relay.succeed(compose("start"))
        relay.wait_until_succeeds(
            compose("exec -T loquet-relay loquet-relay show < /dev/null | grep -c '  sees' | grep -x 4"), timeout=120
        )
        carl.succeed(f"ping -c1 -W2 {ALICE}")
        # Sans plus aucune paire, le relais oublie carl.
        t.assertIn(CARL, admin("show"))
        run(alice, "device remove carl carl-pc")
        relay.wait_until_fails(
            compose(f"exec -T loquet-relay loquet-relay show < /dev/null | grep -F {CARL}"), timeout=120
        )
        # Le redémarrage avait fermé ce groupe.
        run(pc, "open relais")
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("oublié par le relais, un PC peut être invité à nouveau"):
        code = invite(pc, "carl", "--group amis")
        output = run(carl, f"relay join {code} --member ethan")
        t.assertEqual(run(carl, "link list").count("lq-"), 1)
        carl.wait_until_succeeds("loquet relay list | grep -v invité | grep ethan", timeout=60)
        pc.wait_until_succeeds("loquet relay list | grep 'carl: carl-pc'", timeout=60)
        run(pc, "open amis")
        run(carl, "open relais")
        carl.wait_until_succeeds(http(PC), timeout=60)

    with subtest("un téléphone n'a que l'application WireGuard : la config suffit"):
        refused(alice, "relay phone dan", "un PC déjà sur ce relais")
        alice.fail("loquet status | grep dan")
        refused(pc, "relay phone dan", "Mot de passe non donné", user="owner")
        pc.succeed("LANG=fr_FR.UTF-8 loquet relay phone dan --group amis > /root/dan.conf 2> /root/notes")
        t.assertIn("« dan-telephone » est ajouté", pc.succeed("cat /root/notes"))
        config = pc.succeed("cat /root/dan.conf")
        t.assertEqual(config.count("[Peer]"), 2)
        DAN = address_of(pc, "dan")
        t.assertIn(f"Address = {DAN}/32", config)
        phone.succeed(f"install -d -m700 /etc/wireguard; cat > /etc/wireguard/loquet.conf << 'FIN'\n{config}\nFIN")
        phone.succeed("wg-quick up loquet")
        phone.wait_until_succeeds(http(PC), timeout=60)
        phone.fail(http(PC, 3500))
        phone.fail(f"ping -c1 -W2 {ALICE}")
        # Sa clé privée n'est restée nulle part.
        pc.succeed("grep PrivateKey /root/dan.conf | cut -d' ' -f3 | tr -d '\\n' > /root/dan.key; rm /root/dan.conf")
        pc.fail("grep -raFf /root/dan.key /var /run/loquetd /run/loquet /tmp")
        sync_stops(pc)

    with subtest("dans un terminal, un QR code qui se lit vraiment, et ne reste pas affiché"):
        def pane():
            return pc.succeed("tmux capture-pane -p -t qr")

        pc.succeed("tmux new-session -d -s qr -x 60 -y 20 env LANG=fr_FR.UTF-8 bash --norc")
        pc.succeed("tmux send-keys -t qr 'loquet relay phone eve --group amis' Enter")
        pc.wait_until_succeeds("tmux capture-pane -p -t qr | grep 'Agrandis cette fenêtre'", timeout=60)
        pc.succeed("tmux resize-window -t qr -x 120 -y 60")
        pc.wait_until_succeeds("tmux capture-pane -p -t qr | grep 'Scanner un QR code'", timeout=30)
        rows = pane().splitlines()[2:]
        size = max(len(row) for row in rows)
        bits = []
        for row in rows:
            row = row.ljust(size + 4)
            bits.append("".join("1" if c in "█▀" else "0" for c in row))
            bits.append("".join("1" if c in "█▄" else "0" for c in row))
        # Quatre points par carré, agrandis là-bas : la ligne de commande serait trop longue.
        script = (
            "import sys; lines = [str().join(c * 4 for c in l.strip()) for l in sys.stdin for _ in range(4)]; "
            "print('P1', len(lines[0]), len(lines)); print('\\n'.join(lines))"
        )
        pc.succeed("cat > /root/bits << 'FIN'\n" + "\n".join(bits) + "\nFIN")
        pc.succeed(f'python3 -c "{script}" < /root/bits > /root/qr.pbm; rm /root/bits')
        read = pc.succeed("zbarimg -q --raw /root/qr.pbm; rm /root/qr.pbm")
        t.assertIn(f"Address = {address_of(pc, 'eve')}/32", read)
        pc.succeed("tmux send-keys -t qr Enter")
        pc.wait_until_succeeds("tmux capture-pane -p -t qr | grep 'est ajouté'", timeout=10)
        history = pc.succeed("tmux capture-pane -p -S - -t qr")
        t.assertNotIn("█", history)
        pc.succeed("tmux kill-session -t qr")
        # Ce téléphone prend la place de l'autre.
        phone.succeed("wg-quick down loquet")
        phone.succeed(f"cat > /etc/wireguard/loquet.conf << 'FIN'\n{read}\nFIN", "wg-quick up loquet")
        phone.wait_until_succeeds(http(PC), timeout=60)

    with subtest("retirer un téléphone le retire aussi du relais"):
        for member in ["eve", "dan"]:
            address = address_of(pc, member)
            run(pc, f"device remove {member} {member}-telephone")
            phone.fail(http(PC))
            relay.wait_until_fails(
                compose(f"exec -T loquet-relay loquet-relay show < /dev/null | grep -F {address}"), timeout=120
            )

    with subtest("pas de téléphone pendant un accès sensible, et le relais n'en garde rien"):
        run(pc, "permission add amis in SSH", "close amis", "open amis")
        before = admin("show")
        refused(pc, "relay phone fred --group amis", "un accès sensible")
        pc.fail("loquet status | grep fred")
        relay.wait_until_succeeds("true")
        pc.wait_until_succeeds("test ! -e /var/lib/loquet/relay-pending", timeout=60)
        t.assertEqual(admin("show").count("  sees"), before.count("  sees"))
        run(pc, "permission remove amis in SSH")

    with subtest("un relais trop ancien, ou éteint, ne fait rien perdre d'autre"):
        code = invite(pc, "gina")
        relay.succeed(compose("stop"))
        refused(pc, "relay phone gina", "ne répond pas")
        t.assertIn("gina: invité", run(pc, "relay list"))
        t.assertIsNone(address_of(pc, "gina"))
        relay.succeed(compose("start"))
        output = run(bob, f"relay join {code}")
        t.assertIn("« relais-pc » est maintenant un membre", output)
        run(pc, "member remove relais gina")
        sync_stops(pc)

    with subtest("les règles du groupe ne s'exportent pas, la coupure d'urgence coupe tout"):
        refused(pc, "export-nix relais", "ne quitte jamais ce PC")
        run(pc, "lockdown")
        alice.fail(http(PC))
        refused(pc, "relay invite dave", "Coupure d'urgence")
        run(pc, "lockdown --lift", "open relais")
        alice.wait_until_succeeds(http(PC), timeout=60)

    with subtest("ni code, ni secret, ni clé privée dans les journaux ou en clair sur le disque"):
        key = pc.succeed("wg show lq-relais private-key").strip()
        for machine in [*pcs, relay]:
            for code in codes:
                machine.fail(f"journalctl --no-pager -o cat | grep -v COMMAND | grep -F -- '{code[8:]}'")
        pc.succeed(f"printf '%s' '{key}' > /root/key")
        pc.fail("grep -raFf /root/key /var/lib /run/loquetd /tmp")
        pc.fail("journalctl --no-pager -o export | grep -aFf /root/key")
        for path in ["/var/lib/loquet/groups.json", "/var/lib/loquet/links/lq-relais.cred"]:
            t.assertEqual(pc.succeed(f"stat -c '%a %U' {path}").strip(), "600 root")
  '';
}
