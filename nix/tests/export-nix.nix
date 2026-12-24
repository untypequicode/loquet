# Un groupe limité, exporté en code Nix : `exported-group.nix` est, à l'octet près, ce
# que doit afficher `loquet export-nix`. Une autre configuration du PC l'importe, et
# doit donner les mêmes accès, vérifiés avec du vrai trafic. Le lien du groupe est
# importé : le code le déclare, et la clé est à fournir.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses addresses6 keys;

  echo = import ./echo.nix;

  member = node: {
    imports = [
      node
      echo
    ];
    networking.firewall.trustedInterfaces = [ "wg0" ];
  };

  # Des ports de plus que ceux de `echo.nix`, qui répondent comme son port 80.
  extraPorts = [
    3700
    3773
    25565
  ];

  # Sans valeur, réservée à ce test.
  presharedKey = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=";
in
{
  name = "loquet-export-nix";

  nodes = network.nodes // {
    alice = member network.nodes.alice;
    bob = member network.nodes.bob;

    server = {
      imports = [ network.nodes.server ];
      environment.etc."preshared.key".text = presharedKey;
    };

    pc =
      { config, pkgs, ... }:
      {
        imports = [
          network.nodes.pc
          echo
        ];
        environment.systemPackages = [ pkgs.nixfmt ];
        environment.etc = {
          "wg-old.key" = {
            text = keys.pc.private;
            mode = "0400";
          };
          "friends.conf".text = ''
            [Interface]
            PrivateKey = ${keys.pc.private}
            Address = ${addresses.pc}/24
            MTU = 1360
            DNS = 192.0.2.53

            [Peer]
            PublicKey = ${keys.server.public}
            PresharedKey = ${presharedKey}
            Endpoint = ${wireguard.endpoint}
            AllowedIPs = 0.0.0.0/0
          '';
        };
        systemd.services = lib.listToAttrs (
          map (port: {
            name = "echo-${toString port}";
            value = {
              wantedBy = [ "multi-user.target" ];
              serviceConfig.ExecStart = "${lib.getExe pkgs.socat} TCP6-LISTEN:${toString port},ipv6only=0,fork,reuseaddr TCP:127.0.0.1:80";
            };
          }) extraPorts
        );

        # Ce qui disparaît de la configuration suivante.
        services.loquet = lib.mkIf (config.specialisation != { }) {
          links.wg-old = {
            addresses = [ "10.91.0.2" ];
            privateKeyFile = "/etc/wg-old.key";
            server = {
              publicKey = keys.bob.public;
              endpoint = "192.0.2.1:51820";
            };
          };
          services.Passager.tcp = [ 7000 ];
        };

        specialisation.exported.configuration = {
          imports = [ ./exported-group.nix ];
          # Comme si un deuxième groupe exporté avait apporté le même lien.
          services.loquet.links.wg-friends.addresses = [ addresses.pc ];
        };
      };
  };

  testScript = ''
    import json
    import shlex

    PC, ALICE, BOB = "${addresses.pc}", "${addresses.alice}", "${addresses.bob}"
    ALICE6, BOB6 = "${addresses6.alice}", "${addresses6.bob}"
    KEY, PSK = "${keys.pc.private}", "${presharedKey}"
    SWITCH = "/run/booted-system/specialisation/exported/bin/switch-to-configuration test"

    # De quoi piéger une écriture naïve en Nix : guillemets, `''${`, `\`, mot réservé.
    GROUP = "Jeux d'été \"2026\""
    SERVICE = "Mon \"jeu\" $''${pc} \\"
    ALICE_NAME = "with"

    def loquet(*args, user="owner", lang="fr_FR"):
        command = f"LANG={lang}.UTF-8 {shlex.join(['loquet', *args])}"
        return f"su {user} -c {shlex.quote(command)}"

    def without_secret(output):
        t.assertNotIn(KEY, output)
        t.assertNotIn(PSK, output)
        return output

    def run(*args, **options):
        return without_secret(pc.succeed(loquet(*args, **options) + " 2>&1"))

    def refused(*args, explanation):
        status, output = pc.execute(loquet(*args) + " 2>&1")
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)

    def export(group, lang="fr_FR"):
        """Le code affiché, et les alertes de la sortie d'erreur."""
        code = pc.succeed(loquet("export-nix", group, lang=lang) + " 2>/tmp/warnings | tee /tmp/export.nix")
        warnings = pc.succeed("cat /tmp/warnings")
        without_secret(code + warnings)
        pc.succeed("nixfmt --check /tmp/export.nix >&2")
        return code, warnings

    def reached(machine, host, *ports):
        def answers(command):
            return machine.execute(command)[0] == 0

        found = {
            port for port in ports
            if answers(f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/")
        }
        if answers(f"echo hello | socat -t2 - UDP:{host}:5000 | grep hello"):
            found.add("udp")
        if answers(f"ping -c1 -W2 {host}"):
            found.add("ping")
        return found

    PORTS = [80, 3500, 3700, 3773, 8080, 25565]

    def accesses():
        return {
            "alice": reached(alice, PC, *PORTS),
            "bob": reached(bob, PC, *PORTS),
            "vers alice": reached(pc, ALICE, 80, 3500, 8080),
            "vers bob": reached(pc, BOB, 80, 3500, 8080),
        }

    NOTHING = {name: set() for name in ["alice", "bob", "vers alice", "vers bob"]}
    EXPECTED = {
        "alice": {80, 8080, 25565, "udp", "ping"},
        "bob": {80, 3500, 3773, 8080, 25565, "udp", "ping"},
        "vers alice": {80, "ping"},
        "vers bob": {80, 8080, "ping"},
    }

    start_all()
    for machine in [server, alice, bob, pc]:
        machine.wait_for_unit("multi-user.target")
    # Sans la bonne clé partagée, ce PC ne joint personne.
    server.succeed("wg set wg0 peer ${keys.pc.public} preshared-key /etc/preshared.key")
    run("import", "/etc/friends.conf")

    with subtest("un groupe limité, avec tout ce qu'il peut contenir"):
        run("service", "add", SERVICE, "tcp", "8080", "udp", "5000-5001")
        run("group", "add", GROUP)
        refused("export-nix", GROUP, explanation="par quel lien")
        run("group", "link", GROUP, "lq-friends")
        for member in [ALICE_NAME, "bob", "carol"]:
            run("member", "add", GROUP, member, user="root")
        run("device", "add", ALICE_NAME, "pc 1", ALICE, "10.90.0.9")
        run("device", "add", "bob", "portable", BOB, BOB6)
        run("device", "add", "bob", "tablette", "fd90::14")
        run("permission", "add", GROUP, "in", "tcp", "80")
        run("permission", "add", GROUP, "in", SERVICE)
        run("permission", "add", GROUP, "in", "Minecraft")
        run("permission", "add", GROUP, "out", "tcp", "80")
        run("permission", "add", GROUP, "--member", "bob", "in", "tcp", "3490-3780", "--except", "3700")
        run("permission", "add", GROUP, "--member", "bob", "out", "tcp", "8080")
        t.assertEqual(accesses(), NOTHING)
        run("open", GROUP, user="root")
        alice.wait_until_succeeds(f"ping -c1 -W2 {PC}", timeout=60)
        bob.wait_until_succeeds(f"ping -c1 -W2 {PC}", timeout=60)
        t.assertEqual(accesses(), EXPECTED)

    with subtest("le code affiché est celui de l'autre configuration, et ce qui est grave est signalé"):
        with open("${./exported-group.nix}") as file:
            expected = file.read()
        t.maxDiff = None
        code, warnings = export(GROUP)
        t.assertEqual(code, expected)
        t.assertIn("Attention, accès sensible : T3 Code.", warnings)
        t.assertIn("fd90::14", warnings)
        t.assertIn("loquet link remove lq-friends", warnings)
        code, warnings = export(GROUP, lang="en_US")
        t.assertIn("# Group \"Jeux", code)
        t.assertIn("sensitive access: T3 Code.", warnings)
        t.assertIn("Loquet never exports the private key", code)

    with subtest("un groupe vide reste fermé dans les deux sens"):
        run("group", "add", "vide")
        run("group", "link", "vide", "wg-old")
        run("permission", "remove", "vide", "out", "all")
        code, warnings = export("vide")
        # Un lien de NixOS est seulement nommé.
        t.assertIn("    link = \"wg-old\";\n", code)
        t.assertNotIn("links", code)
        t.assertIn("    outgoing = { };\n", code)
        t.assertEqual(warnings, "")
        run("group", "remove", "vide")

    with subtest("l'appareil principal est exporté"):
        run("group", "add", "deux")
        run("group", "link", "deux", "lq-friends")
        run("member", "add", "deux", "dave", user="root")
        run("device", "add", "dave", "fixe", "10.90.0.20")
        run("device", "add", "dave", "tour", "10.90.0.21")
        run("member", "primary", "dave", "tour")
        code, warnings = export("deux")
        t.assertIn("primaryDevice = \"tour\";\n", code)
        run("group", "remove", "deux")

    for name, link in [("ancien", "wg-old"), ("autre", "lq-friends")]:
        run("group", "add", name)
        run("group", "link", name, link)
        run("permission", "add", name, "in", "Passager")
    run("close", GROUP)
    t.assertEqual(accesses(), NOTHING)

    with subtest("ce code donne les mêmes accès, sans ouverture"):
        pc.succeed(f"{SWITCH} >&2 || true")
        # Sans sa clé, le nouveau lien ne démarre pas.
        t.assertEqual(accesses(), NOTHING)
        pc.succeed("grep -o 'PrivateKey = .*' /etc/friends.conf | cut -d' ' -f3 > /tmp/key")
        pc.succeed("grep -o 'PresharedKey = .*' /etc/friends.conf | cut -d' ' -f3 > /tmp/psk")
        pc.succeed(
            "install -Dm400 /tmp/key /run/agenix/wg-friends",
            "install -Dm400 /tmp/psk /run/agenix/wg-friends-psk",
        )
        alice.wait_until_succeeds(f"ping -c1 -W2 {PC}", timeout=60)
        bob.wait_until_succeeds(f"ping -c1 -W2 {PC}", timeout=60)
        t.assertEqual(accesses(), EXPECTED)
        t.assertIn("mtu 1360", pc.succeed("ip link show dev wg-friends"))

    with subtest("un groupe à la fois dans NixOS et dans Loquet est signalé"):
        t.assertEqual(run("status").count("Aussi déclaré dans la config NixOS"), 1)
        code, warnings = export(GROUP)
        t.assertIn("la config NixOS déclare déjà un groupe", warnings)
        t.assertIn("la config NixOS déclare déjà un groupe", code)
        # Fermer celui de Loquet laisserait croire que tout est fermé.
        refused("close", GROUP, explanation="qui resterait ouvert")
        # L'ouverture de l'un n'est pas celle de l'autre.
        run("open", GROUP, user="root")
        groups = json.loads(run("status", "--json"))["groups"]
        openings = {g["permanent"]: len(g["openings"]) for g in groups if g["name"] == GROUP}
        t.assertEqual(openings, {True: 0, False: 1})
        # Les membres sont encore dans le groupe de NixOS : aucun rappel.
        t.assertEqual(run("group", "remove", GROUP), "")
        t.assertNotIn("Aussi déclaré", run("status"))
        # L'ancien lien s'arrête, et le serveur ne répond plus qu'au nouveau.
        alice.wait_until_succeeds(f"ping -c1 -W2 {PC}", timeout=60)
        t.assertEqual(accesses(), EXPECTED)
        refused("export-nix", GROUP, explanation="est déclaré dans la config NixOS")
        run("close", GROUP)
        t.assertEqual(accesses(), NOTHING)

    with subtest("un lien déjà déclaré par un premier export n'est pas répété"):
        code, warnings = export("autre")
        t.assertIn("groups.autre.link = \"wg-friends\";\n", code)
        t.assertNotIn("links", code)
        t.assertIn("Services retirés, car ils n'existent plus : Passager.", warnings)

    with subtest("une demande impossible est expliquée"):
        refused("export-nix", "inconnu", explanation="Aucun groupe « inconnu »")
        refused("export-nix", "ancien", explanation="Aucun lien « wg-old »")
        status, output = pc.execute(loquet("export-nix") + " 2>&1")
        t.assertEqual(status, 2, output)
        t.assertIn("Il manque un argument", output)
  '';
}
