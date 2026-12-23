# Un membre joint par Tailscale, puis aussi par WireGuard, avec du vrai trafic : bob et
# alice sont chacun d'un autre compte que le PC.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) serverAddress wireguard;

  tailscale = import ./headscale.nix { inherit serverAddress; };
  inherit (tailscale) open;

  # À importer : la clé n'a aucune valeur.
  config = ''
    [Interface]
    PrivateKey = ${wireguard.keys.pc.private}
    Address = ${wireguard.addresses.pc}/32

    [Peer]
    PublicKey = ${wireguard.keys.server.public}
    Endpoint = ${wireguard.endpoint}
    AllowedIPs = 0.0.0.0/0
  '';
in
{
  name = "loquet-tailscale-member";

  nodes = {
    server = { pkgs, ... }: {
      imports = [
        network.nodes.server
        tailscale.server
      ];
      environment.systemPackages = [ pkgs.sqlite ];
    };

    alice = open network.nodes.alice;
    bob = open network.nodes.bob;

    pc = {
      imports = [
        network.nodes.pc
        tailscale.onTailscale
        tailscale.webImage
      ];
      # Des règles qui ouvriraient Tailscale à tous sans Loquet.
      services.tailscale.openFirewall = true;
      networking.firewall.interfaces.tailscale0.allowedTCPPorts = [ 80 ];
      environment.etc."box.conf".text = config;
    };
  };

  testScript = tailscale.helpers + ''
    BY_WIREGUARD = "${wireguard.addresses.pc}"
    BOB_BY_WIREGUARD = "${wireguard.addresses.bob}"

    def loquet(args, user="root", env="LANG=fr_FR.UTF-8"):
        return f"su {user} -c {json.dumps(f'{env} loquet {args} 2>&1')}"

    def run(*commands):
        """En root : polkit l'accepte sans mot de passe."""
        return [pc.succeed(loquet(args)) for args in commands][-1]

    def refused(args, explanation, user="root"):
        t.assertIn(explanation, pc.fail(loquet(args, user)))

    def needs_password(args):
        """Sans terminal, owner ne peut pas le donner."""
        refused(args, "Mot de passe non donné", user="owner")

    def status():
        return json.loads(run("status --json"))

    def shared():
        return {d["name"]: d["addresses"] for d in status().get("shared_devices", [])}

    def device(name="portable"):
        [group] = [g for g in status()["groups"] if g["name"] == "amis"]
        [found] = [d for m in group["members"] for d in m["devices"] if d["name"] == name]
        return found

    def leads_to(name):
        """Les adresses du nom. Aucune s'il ne mène nulle part."""
        _, output = pc.execute(f"getent ahosts {name}")
        return {line.split()[0] for line in output.splitlines()}

    def plain(addresses):
        return {bare(address) for address in addresses}

    def allowed(address, ports=(80,), others=(3500, 8080)):
        """bob entre par ces ports, et par eux seuls."""
        for port in ports:
            bob.wait_until_succeeds(http(address, port), timeout=60)
        bob.succeed(udp(address, 5000), f"ping -c1 -W3 {bare(address)}")
        for port in others:
            bob.fail(http(address, port))
        bob.fail(udp(address, 5001))

    def blocked(source, address):
        for port in [80, 3500, 8080, 8090]:
            source.fail(http(address, port))
        source.fail(udp(address, 5000), f"ping -c1 -W3 {bare(address)}")

    def out_blocked(address):
        pc.fail(http(address), udp(address, 5000), f"ping -c1 -W3 {bare(address)}")

    def check(member, port, answer, reason=None, **details):
        """La réponse de Loquet, qui doit être celle du vrai trafic à chaque adresse."""
        _, output = pc.execute(loquet(f"check {member} {port} --json"))
        found = json.loads(output)
        t.assertEqual((found["answer"], found.get("reason")), (answer, reason), output)
        t.assertEqual(found, found | details)
        own = {"wireguard": [BY_WIREGUARD], "tailscale": PC}
        for one in found["addresses"]:
            is_ipv6 = ":" in one["address"]
            [target] = [a for a in own[one["via"]] if a.startswith("[") == is_ipv6]
            passes = bob.execute(http(target, port))[0] == 0
            t.assertEqual(one["answer"] == "yes", passes, one)
        return found["addresses"]

    def follow_stops():
        pc.succeed(
            "mv /run/tailscale/tailscaled.sock /run/tailscale/away",
            "systemctl restart loquet-own-devices.service",
        )

    def follow_starts():
        pc.succeed("mv /run/tailscale/away /run/tailscale/tailscaled.sock")

    start_headscale(["owner", "bob", "alice"], [alice, bob, pc])
    PC = join(pc, "owner")
    BOB = join(bob, "bob")
    ALICE = join(alice, "alice")
    for machine in [alice, bob]:
        tunnel_works(machine, PC[0])

    with subtest("les appareils d'autres comptes sont listés, et bloqués"):
        retry(lambda _: len(shared()) == 2, timeout_seconds=30)
        t.assertEqual(shared(), {
            "alice": [bare(address) for address in ALICE],
            "bob": [bare(address) for address in BOB],
        })
        t.assertEqual(status()["own_devices"], [])
        output = run("status")
        t.assertIn("Appareils partagés par Tailscale, encore à aucun membre\n", output)
        # Le compte suit, quand tailscaled le connaît déjà.
        t.assertIn(f"  bob ({', '.join(bare(address) for address in BOB)})", output)
        for address in PC:
            blocked(bob, address)
        for address in BOB:
            out_blocked(address)

    with subtest("associer un appareil à un nouveau membre demande le mot de passe"):
        run("group add amis")
        refused("device attach bob portable bob", "Aucun membre « bob »", user="owner")
        needs_password("member add amis bob")
        run("member add amis bob")
        refused("device attach bob portable inconnu", "Aucun appareil d'un autre compte")
        # Un appareil du PC lui-même n'est pas à un autre compte.
        refused(f"device attach bob portable {PC[0]}", "Aucun appareil d'un autre compte")
        run("device attach bob portable bob")
        t.assertEqual(list(shared()), ["alice"])
        t.assertEqual(device()["tailscale"]["addresses"], [bare(address) for address in BOB])
        t.assertIn(f"bob: portable (Tailscale {', '.join(map(bare, BOB))})", run("status"))

    with subtest("un appareil n'est associé qu'une fois"):
        run("member add amis alice")
        refused("device attach alice pc bob", "déjà associé : bob, portable")
        refused("device attach bob portable alice", "déjà associé à un autre appareil")

    with subtest("éteint, le groupe bloque son appareil dans les deux sens"):
        run("permission add amis in tcp 80", "permission add amis in udp 5000")
        for address in PC:
            blocked(bob, address)
        for address in BOB:
            out_blocked(address)
        check("bob", 80, "no", "group_off", group="amis")

    with subtest("ouvert, il donne les autorisations du membre, et rien à un autre"):
        run("open amis")
        for address in PC:
            allowed(address)
            blocked(alice, address)
        for address in BOB:
            pc.succeed(http(address, 3500), udp(address, 5000), f"ping -c1 -W3 {bare(address)}")
        for address in ALICE:
            out_blocked(address)
        check("bob", 80, "yes")
        check("bob", 3500, "no", "not_permitted")
        t.assertIn("règles du compte Tailscale", pc.succeed(loquet("check bob 80")))

    with subtest("une autorisation retirée et une fermeture coupent la connexion en cours"):
        run("permission add amis in tcp 3600")
        start_drip(bob, PC[0])
        t.assertTrue(drip_moves(bob))
        run("permission remove amis in tcp 3600")
        t.assertFalse(drip_moves(bob))
        run("permission add amis in tcp 3600")
        start_drip(bob, PC[1])
        start_drip(pc, BOB[0])
        run("close amis")
        t.assertFalse(drip_moves(bob))
        t.assertFalse(drip_moves(pc))

    with subtest("l'ouverture expire même sans loquetd"):
        run("open amis --for 20s")
        start_drip(bob, PC[0])
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        pc.sleep(20)
        t.assertFalse(drip_moves(bob))
        blocked(bob, PC[0])
        pc.succeed("systemctl start loquetd.socket")
        check("bob", 80, "no", "opening_expired", group="amis")
        run("permission remove amis in tcp 3600", "open amis")

    with subtest("un port publié par Docker suit les mêmes autorisations"):
        pc.succeed(
            "docker load < /etc/web.tar.gz",
            "docker run -d --init --restart always --name web -p 8090:80 web:test",
        )
        pc.wait_until_succeeds(http("127.0.0.1", 8090), timeout=60)
        bob.fail(http(PC[0], 8090))
        run("permission add amis in tcp 8090")
        bob.succeed(http(PC[0], 8090))
        alice.fail(http(PC[0], 8090))
        run("permission remove amis in tcp 8090")
        bob.fail(http(PC[0], 8090))

    with subtest("recharger le pare-feu garde l'ouverture"):
        pc.succeed("systemctl reload nftables.service")
        allowed(PC[0])
        blocked(alice, PC[0])

    with subtest("sans nouvelles de tailscaled, l'appareil du membre est bloqué"):
        start_drip(pc, BOB[0])
        follow_stops()
        pc.wait_until_fails(f"su owner -c 'loquet status' | grep {BOB[0]}", timeout=30)
        blocked(bob, PC[0])
        t.assertFalse(drip_moves(pc))
        check("bob", 80, "no", "not_shared", device="portable")
        t.assertIn("portable (absent de Tailscale)", run("status"))
        t.assertEqual(leads_to("portable"), set())

    with subtest("son absence ne dispense pas du mot de passe pour un accès sensible"):
        needs_password("permission add amis in tcp 22")
        follow_starts()
        allowed(PC[0])

    with subtest("associer un appareil à un groupe ouvert sur un accès sensible le demande aussi"):
        run("permission add amis in SSH")
        needs_password("device attach alice tour alice")
        blocked(alice, PC[0])
        run("permission remove amis in SSH")

    with subtest("un accès arrêté avec son suivi, même brutalement"):
        pc.succeed("systemctl kill -s KILL loquet-own-devices.service")
        # Il revient avec la même liste.
        pc.sleep(8)
        allowed(PC[0])
        pc.succeed("systemctl stop loquet-own-devices.service")
        blocked(bob, PC[0])
        pc.succeed("systemctl start loquet-own-devices.service")
        allowed(PC[0])

    with subtest("sans lien WireGuard, le groupe ne s'exporte pas"):
        refused("export-nix amis", "n'est joignable que par Tailscale")

    with subtest("par deux liens, l'appareil a les mêmes autorisations"):
        run("import /etc/box.conf", f"device add bob portable {BOB_BY_WIREGUARD}")
        for address in [BY_WIREGUARD, *PC]:
            allowed(address)
        pc.succeed(http(BOB_BY_WIREGUARD, 3500))
        links = [one["via"] for one in check("bob", 80, "yes")]
        t.assertEqual(sorted(links), ["tailscale", "tailscale", "wireguard"])
        run("permission add amis --member bob in tcp 3500")
        for address in [BY_WIREGUARD, *PC]:
            allowed(address, ports=[80, 3500], others=[8080])
        run("permission remove amis --member bob in tcp 3500")
        check("bob", 3500, "no", "not_permitted")
        t.assertIn("Lien Tailscale retiré", run("export-nix amis"))

    with subtest("le lien préféré change l'adresse du nom, sans toucher aux autorisations"):
        # Le deuxième lien n'a pas déplacé le nom.
        t.assertEqual(leads_to("portable"), plain(BOB))
        t.assertEqual(leads_to("bob"), plain(BOB))
        run("device prefer bob portable wireguard")
        t.assertEqual(leads_to("portable"), {BOB_BY_WIREGUARD})
        t.assertEqual(leads_to("bob"), {BOB_BY_WIREGUARD})
        # Le site de bob voit l'adresse de ce PC sur le lien.
        t.assertEqual(pc.succeed(http("portable", 3500)), BY_WIREGUARD)
        for address in [BY_WIREGUARD, *PC]:
            allowed(address)
        run("device prefer bob portable tailscale")
        t.assertIn(pc.succeed(http("portable", 3500)), plain(PC))
        for address in [BY_WIREGUARD, *PC]:
            allowed(address)
        refused("device prefer alice tour tailscale", "n'a pas d'appareil « tour »")

    with subtest("aucune bascule quand un lien tombe"):
        follow_stops()
        pc.wait_until_fails(f"getent ahosts portable | grep {BOB[0]}", timeout=30)
        t.assertEqual(leads_to("portable"), set())
        allowed(BY_WIREGUARD)
        follow_starts()
        allowed(PC[0])
        run("device prefer bob portable wireguard")
        pc.succeed("ip link set lq-box down")
        pc.fail(http("portable", 3500))
        t.assertEqual(leads_to("portable"), {BOB_BY_WIREGUARD})
        allowed(PC[0])
        check("bob", 80, "yes")
        pc.succeed("systemctl restart loquet-imported-link@lq-box")
        allowed(BY_WIREGUARD)
        run("device prefer bob portable tailscale")

    with subtest("la coupure d'urgence coupe les deux liens"):
        start_drip(pc, BOB[0])
        run("lockdown")
        t.assertFalse(drip_moves(pc))
        for address in [BY_WIREGUARD, *PC]:
            blocked(bob, address)
        pc.succeed("systemctl reload nftables.service")
        blocked(bob, PC[0])
        check("bob", 80, "no", "lockdown")
        run("lockdown --lift")
        blocked(bob, PC[0])
        run("open amis")
        allowed(PC[0])

    with subtest("l'accès suit l'appareil, pas son adresse ni son nom"):
        # Tailscale donne à alice les adresses et le nom de bob, et inversement.
        server.succeed("systemctl stop headscale.service")
        columns = ["ipv4", "ipv6", "given_name"]
        swap = ", ".join(
            f"{c} = (SELECT o.{c} FROM swap o WHERE o.id != nodes.id)" for c in columns
        )
        server.succeed(
            "sqlite3 /var/lib/headscale/db.sqlite"
            " \"CREATE TEMP TABLE swap AS SELECT * FROM nodes WHERE hostname IN ('alice', 'bob');"
            f" UPDATE nodes SET {swap} WHERE id IN (SELECT id FROM swap);\"",
            "systemctl start headscale.service",
        )
        BOB, ALICE = ALICE, BOB
        for machine, address in [(bob, BOB[0]), (alice, ALICE[0])]:
            machine.wait_until_succeeds(f"tailscale ip | grep -x {address}", timeout=120)
            tunnel_works(machine, PC[0])
        retry(
            lambda _: device()["tailscale"]["addresses"] == [bare(a) for a in BOB],
            timeout_seconds=60,
        )
        allowed(PC[0])
        for address in PC:
            blocked(alice, address)
        t.assertEqual(leads_to("portable"), plain(BOB))

    with subtest("un appareil retiré puis revenu n'hérite de rien"):
        start_drip(pc, BOB[0])
        # Il porte maintenant le nom d'alice.
        remove("alice")
        retry(lambda _: "addresses" not in device()["tailscale"], timeout_seconds=30)
        t.assertFalse(drip_moves(pc))
        forget_identity(bob)
        BOB = join(bob, "bob")
        tunnel_works(bob, PC[0])
        retry(lambda _: len(shared()) == 2, timeout_seconds=30)
        for address in PC:
            blocked(bob, address)
        # L'autre lien n'a rien perdu.
        allowed(BY_WIREGUARD)
        refused(f"device attach bob portable {BOB[0]}", "déjà associé à un autre appareil")
        run("device detach bob portable", f"device attach bob portable {BOB[0]}")
        for address in [BY_WIREGUARD, *PC]:
            allowed(address)

    with subtest("après un redémarrage, l'appareil reste associé, et fermé"):
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("tailscaled.service")
        tunnel_works(bob, PC[0])
        retry(lambda _: "addresses" in device()["tailscale"], timeout_seconds=60)
        blocked(bob, PC[0])
        run("open amis")
        allowed(PC[0])

    with subtest("passé dans Mes PC, l'appareil n'est plus à un membre"):
        for node in headscale("nodes list"):
            if node["user"]["name"] == "bob":
                server.succeed(f"headscale nodes delete -i {node['id']} --force")
        forget_identity(bob)
        BOB = join(bob, "owner")
        bob.wait_until_succeeds(http(PC[0], 8080), timeout=60)
        t.assertNotIn("addresses", device()["tailscale"])
        refused(f"device attach alice tour {BOB[0]}", "Aucun appareil d'un autre compte")
        run("lockdown")
        # Tailscale passait peut-être par le lien WireGuard, que la coupure arrête : il lui
        # faut quelques secondes pour trouver un autre chemin.
        bob.wait_until_succeeds(http(PC[0], 8080), timeout=60)
        run("lockdown --lift", "open amis")

    with subtest("retirer le membre rappelle ses deux liens, et coupe tout"):
        output = run("member remove amis bob")
        t.assertIn("sur le serveur WireGuard", output)
        t.assertIn("arrête aussi ce partage", output)
        blocked(bob, BY_WIREGUARD)
  '';
}
