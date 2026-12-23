# Les noms simples, vérifiés en ouvrant de vraies connexions par nom : curl dit à quelle
# adresse il a parlé.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) serverAddress wireguard;
  inherit (wireguard) addresses keys;

  echo = import ./echo.nix;

  # Une deuxième adresse de bob, pour un deuxième appareil.
  otherAddress = "10.90.0.5";

  open = node: {
    imports = [
      node
      echo
    ];
    networking.firewall.trustedInterfaces = [
      "eth1"
      "wg0"
    ];
  };
in
{
  name = "loquet-names";

  nodes = {
    alice = { pkgs, ... }: {
      imports = [ (open network.nodes.alice) ];
      environment.systemPackages = [ pkgs.dig ];
    };
    bob = {
      imports = [ (open network.nodes.bob) ];
      networking.wireguard.interfaces.wg0.ips = [ "${otherAddress}/32" ];
    };

    # Le DNS habituel du PC.
    server = { pkgs, ... }: {
      imports = [ (open network.nodes.server) ];
      environment.systemPackages = [ pkgs.tcpdump ];
      services.dnsmasq = {
        enable = true;
        settings.address = "/public.example/${serverAddress}";
      };
    };

    pc = {
      imports = [
        network.nodes.pc
        echo
      ];
      networking = {
        nameservers = [ serverAddress ];
        # L'adresse publique d'alice.
        hosts."192.168.1.30" = [ "imprimante" ];
      };
      services.loquet = {
        links.wg-friends = {
          addresses = [ addresses.pc ];
          # Une clé de test : un vrai secret n'irait pas dans le Nix store.
          privateKeyFile = "/etc/wg-friends.key";
          server = {
            publicKey = keys.server.public;
            inherit (wireguard) endpoint;
          };
        };
        groups.friends = {
          link = "wg-friends";
          members.alice = {
            devices = {
              laptop.addresses = [ addresses.alice ];
              phone.addresses = [ "10.90.0.6" ];
            };
            primaryDevice = "laptop";
          };
        };
      };
      environment.etc."wg-friends.key" = {
        text = keys.pc.private;
        mode = "0400";
      };

      specialisation = {
        # Prend après coup des noms de Loquet.
        taken.configuration = {
          # L'adresse publique de bob.
          networking.hosts."192.168.1.40" = [ "portable" ];
          services.loquet.groups.friends.members.carol.devices."PC fixe".addresses = [ "10.90.0.7" ];
        };
        resolved.configuration.services.resolved.enable = true;
      };
    };
  };

  testScript = ''
    import json

    ALICE, BOB, OTHER = "${addresses.alice}", "${addresses.bob}", "${otherAddress}"
    PRINTER, SERVER = "192.168.1.30", "${serverAddress}"
    SWITCH = "/run/booted-system/{}bin/switch-to-configuration test 2>&1"

    def loquet(args, user="owner"):
        return f"su {user} -c 'LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="owner"):
        for args in commands:
            output = pc.succeed(loquet(args, user))
        return output

    def refused(args, explanation, user="owner"):
        before = names()
        status, output = pc.execute(loquet(args, user))
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)
        t.assertEqual(names(), before)

    def names():
        return json.loads(run("status --json"))["names"]

    def reached(name, port=3500):
        """L'adresse qui a répondu."""
        return pc.succeed(
            "curl -sf --noproxy '*' -m 5 -o /dev/null -w '%{remote_ip}'" + f" http://{name}:{port}/"
        )

    def leads_to(expected):
        for name, address in expected.items():
            t.assertEqual(reached(name), address, name)

    def unknown(name):
        pc.fail(f"getent ahosts {name}")

    def other_names_work():
        leads_to({"localhost": "::1", "imprimante": PRINTER, "public.example": SERVER})
        pc.succeed("getent ahostsv4 pc | grep '^127.0.0.2 '", "curl -sf -m 5 http://pc:3500")

    start_all()
    for machine in [server, alice, bob, pc]:
        machine.wait_for_unit("multi-user.target")
    server.succeed(
        f"wg set wg0 peer '${keys.bob.public}' allowed-ips {BOB}/32,{OTHER}/32",
        f"ip route replace {OTHER}/32 dev wg0",
    )
    pc.wait_until_succeeds(f"curl -sf -m 3 http://{ALICE}:3500", timeout=60)

    with subtest("les membres et les appareils de NixOS ont un nom dès le démarrage"):
        leads_to({"laptop": ALICE, "alice": ALICE, "LapTop": ALICE})
        other_names_work()

    with subtest("un nom libre devient un nom simple, que status affiche"):
        run("group add jeux", 'member add jeux "Zoé B"', user="root")
        output = run('device add "Zoé B" "PC fixe" ' + BOB, "status")
        t.assertIn(
            "\n\nNoms simples, sur ce PC seulement\n"
            f"  zoe-b: Zoé B, PC fixe ({BOB})\n"
            f"  pc-fixe: Zoé B, PC fixe ({BOB})\n"
            f"  alice: alice, laptop ({ALICE})\n",
            output,
        )

    with subtest("un nom existe même quand le groupe est éteint, et n'ouvre rien"):
        pc.succeed(f"getent ahostsv4 pc-fixe | grep '^{BOB} '")
        pc.fail("curl -sf -m 3 http://pc-fixe:3500")
        run("open jeux")
        pc.wait_until_succeeds("curl -sf -m 3 http://pc-fixe:3500", timeout=60)
        leads_to({"pc-fixe": BOB, "zoe-b": BOB})

    def devices_can_change():
        run(f'device add "Zoé B" portable {OTHER}')
        # Le nom du membre ne bouge pas tout seul.
        leads_to({"portable": OTHER, "pc-fixe": BOB, "zoe-b": BOB})
        run('member primary "Zoé B" portable')
        leads_to({"zoe-b": OTHER})
        run('device rename "Zoé B" portable Tour')
        leads_to({"tour": OTHER, "zoe-b": OTHER})
        unknown("portable")
        run('device remove "Zoé B" Tour')
        leads_to({"zoe-b": BOB})
        unknown("tour")
        other_names_work()

    with subtest("ajouter, renommer et retirer un appareil change les noms tout de suite"):
        devices_can_change()

    with subtest("sans appareil principal, le nom du membre ne mène nulle part"):
        run(f'device add "Zoé B" portable {OTHER}', 'device add "Zoé B" tablette 10.90.0.8')
        run('device remove "Zoé B" "PC fixe"')
        unknown("zoe-b")
        t.assertIn("sans nom: Zoé B (choisis l'appareil principal", run("status"))
        run('member primary "Zoé B" portable', f'device add "Zoé B" "PC fixe" {BOB}')
        run('device remove "Zoé B" tablette')
        leads_to({"zoe-b": OTHER, "pc-fixe": BOB})
        refused('member primary "Zoé B" tablette', "pas d'appareil « tablette »")
        refused("member primary alice phone", "déclaré dans la config NixOS")

    with subtest("un nom déjà pris ou inutilisable est refusé, avec une explication"):
        for name, reason in {
            "Laptop": "déjà le nom de l'appareil « laptop » de « alice »",
            "alice": "déjà le nom du membre « alice »",
            "Zoe b": "déjà le nom du membre « Zoé B »",
            "PC": "désigne déjà ce PC",
            "localhost": "désigne déjà ce PC",
            "Imprimante": "déjà un hôte déclaré dans la config NixOS",
            "Дом": "au moins une lettre",
            "1234": "au moins une lettre",
            "0x7f": "au moins une lettre",
            "...": "au moins une lettre",
        }.items():
            refused(f'device add "Zoé B" "{name}" 192.0.2.9', reason)
            refused(f'device rename "Zoé B" portable "{name}"', reason)
            # Le même nom de membre désigne la même personne : alice peut être des deux groupes.
            if name != "alice":
                refused(f'member add jeux "{name}"', "", user="root")
        refused('device rename "Zoé B" portable "PC fixe"', "PC fixe")
        other_names_work()

    with subtest("un nom ne peut rien ajouter d'autre au fichier des hôtes"):
        run('device add "Zoé B" "x # 192.0.2.9 imprimante localhost" 10.90.0.8')
        pc.succeed("getent ahostsv4 x-192-0-2-9-imprimante-localhost | grep '^10.90.0.8 '")
        other_names_work()
        run('device remove "Zoé B" "x # 192.0.2.9 imprimante localhost"')

    with subtest("une adresse désactivée par un conflit n'a plus de nom"):
        pc.succeed(f"ip address add {OTHER}/32 dev eth2")
        pc.wait_until_fails("getent ahosts portable", timeout=30)
        t.assertIn("sans nom: Zoé B, portable (aucune adresse utilisable)", run("status"))
        pc.succeed(f"ip address del {OTHER}/32 dev eth2")
        pc.wait_until_succeeds("curl -sf -m 3 http://portable:3500", timeout=30)

    def stays_here():
        """Le DNS du PC et ses voisins ne voient passer que les autres noms."""
        server.succeed("rm -f /tmp/names")
        server.execute("tcpdump -U -n -i eth1 -w /tmp/names udp >&2 &")
        server.wait_until_succeeds("test -s /tmp/names")
        leads_to({"portable": OTHER, "zoe-b": OTHER, "laptop": ALICE, "public.example": SERVER})
        server.succeed("sleep 2; pkill tcpdump; sleep 1")
        seen = server.succeed("tcpdump -n -A -r /tmp/names 2>/dev/null")
        t.assertIn("public", seen)
        for name in ["portable", "zoe", "laptop"]:
            t.assertNotIn(name, seen)
        # Personne ne l'apprend non plus en demandant au PC.
        for port in [53, 5353, 5355]:
            answer = alice.execute(f"dig +short +time=2 +tries=1 -p {port} @192.168.1.20 portable")
            t.assertNotIn(OTHER, answer[1])

    with subtest("les noms ne sortent pas de ce PC"):
        stays_here()

    with subtest("un nom pris après coup par NixOS ne trompe personne"):
        pc.succeed(SWITCH.format("specialisation/taken/"))
        # L'hôte déclaré l'emporte.
        leads_to({"portable": "192.168.1.40", "zoe-b": OTHER, "laptop": ALICE})
        # Entre deux membres, aucun ne l'emporte.
        unknown("pc-fixe")
        output = run("status")
        for line in [
            "Zoé B, portable (« portable » est déjà un hôte déclaré",
            "Zoé B, PC fixe (« pc-fixe » est déjà le nom de l'appareil « PC fixe » de « carol »)",
            "carol, PC fixe (« pc-fixe » est déjà le nom de l'appareil « PC fixe » de « Zoé B »)",
        ]:
            t.assertIn(f"\n  sans nom: {line}", output)
        # Le propriétaire peut encore changer ces appareils, et s'en sortir.
        run(f'device add "Zoé B" portable {OTHER}', 'device rename "Zoé B" "PC fixe" bureau')
        leads_to({"bureau": BOB})
        pc.succeed(SWITCH.format(""))
        leads_to({"portable": OTHER, "bureau": BOB, "zoe-b": OTHER})
        run('device rename "Zoé B" bureau "PC fixe"')

    with subtest("avec systemd-resolved, tout marche pareil"):
        pc.succeed(SWITCH.format("specialisation/resolved/"))
        pc.wait_for_unit("systemd-resolved.service")
        leads_to({"portable": OTHER, "pc-fixe": BOB, "zoe-b": OTHER})
        stays_here()
        run('device remove "Zoé B" portable')
        devices_can_change()
        pc.succeed(SWITCH.format(""))
        run(f'device add "Zoé B" portable {OTHER}', 'member primary "Zoé B" portable')

    with subtest("après un redémarrage, les noms sont là sans loquetd"):
        pc.shutdown()
        pc.start()
        pc.wait_for_unit("multi-user.target")
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        pc.succeed(
            f"getent ahostsv4 zoe-b | grep '^{OTHER} '",
            f"getent ahostsv4 pc-fixe | grep '^{BOB} '",
        )
        pc.wait_until_succeeds("curl -sf -m 3 http://laptop:3500", timeout=60)
        leads_to({"laptop": ALICE, "alice": ALICE})
        other_names_work()
  '';
}
