# L'interface, dans un vrai terminal : on tape des touches dans tmux, on lit l'écran,
# et on vérifie l'effet avec du vrai trafic.
{ lib, loquetModule }:

let
  common = import ./tui-common.nix { inherit lib loquetModule; };
in
{
  name = "loquet-tui";

  nodes = common.nodes // {
    pc = {
      imports = [ common.nodes.pc ];
      services.loquet.ownDevices.bureau = {
        link = "wg-friends";
        addresses = [ "10.90.0.50" ];
      };
    };
  };

  testScript = common.helpers + ''
    def openings(name):
        return next(g for g in status()["groups"] if g["name"] == name)["openings"]

    def only_opening(name, member=None):
        [opening] = openings(name)
        t.assertEqual(opening["member"], member)
        return opening["seconds_left"]

    def start_drip():
        """Une connexion qui reçoit des données du PC sans arrêt."""
        bob.execute("pkill socat; rm -f /tmp/drip")
        bob.execute(f"socat -u TCP:{PC}:3600 CREATE:/tmp/drip >/dev/null 2>&1 &")
        bob.wait_until_succeeds("test -s /tmp/drip", timeout=30)

    def drip_moves():
        size = "stat -c %s /tmp/drip"
        before = bob.succeed(size)
        bob.succeed("sleep 3")
        return bob.succeed(size) != before

    def cut():
        keys("!")
        sees("Couper tout de suite")
        keys("Enter")
        sees("COUPURE D'URGENCE :")

    def nothing_passes():
        for port in [80, 3500, 8080]:
            bob.fail(http(port))
        t.assertTrue(status()["lockdown"])

    run(
        "service add Flux tcp 3500",
        "service mark Flux",
        "group add admin",
        "member add admin bob",
        "permission add admin in Flux",
        "group add jeux",
        "member add jeux bob",
        "member add jeux carol",
        f"device add bob portable {BOB}",
        "permission add jeux in tcp 8080",
        "permission add jeux in tcp 3600",
        user="root",
    )
    log_in()

    with subtest("sans terminal, la commande seule explique toujours son usage"):
        code, output = pc.execute(loquet(""))
        t.assertEqual(code, 2)
        t.assertIn("loquet status", output)

    with subtest("les groupes, membres et autorisations sont affichés, NixOS compris"):
        start_tui()
        sees("GROUPES", "admin", "jeux", "éteint")
        go_to("web")
        sees("permanent", "déclaré dans NixOS, lecture seule", "bob", "TCP 80", "ENTRANT", "SORTANT")
        go_to("jeux")
        sees("Groupe limité · wg-friends", "carol", "aucun appareil", "TCP 8080")

    with subtest("Mes PC est montré à part, et reste ouvert"):
        go_to("Mes PC")
        sees("toujours ouvert", "APPAREILS", "bureau", "10.90.0.50")
        own = {"pc": ["100.64.0.1"], "devices": [{"name": "salon", "addresses": ["100.64.0.2"]}]}
        pc.succeed(
            f"echo '{json.dumps(own)}' > /var/lib/loquet/own-devices.json",
            "systemctl start loquet-refresh",
        )
        sees("salon", "100.64.0.2", "bureau", timeout=10)
        keys("o")
        sees("Mes PC reste toujours ouvert")
        go_to("jeux")

    with subtest("ouvrir un groupe : 2 h par défaut"):
        bob.fail(http(8080))
        keys("o")
        sees("tous les membres", "(•) 2 h")
        keys("Enter")
        sees("Ouvert : jeux", "1 h 59 min")
        bob.wait_until_succeeds(http(8080), timeout=30)
        t.assertTrue(7100 < only_opening("jeux") <= 7200)
        capture("ouvert")

    with subtest("refermer coupe la connexion en cours, sans mot de passe"):
        start_drip()
        t.assertTrue(drip_moves())
        keys("f")
        sees("Fermé : jeux")
        t.assertFalse(drip_moves())
        bob.fail(http(8080))
        t.assertEqual(openings("jeux"), [])

    with subtest("ouvrir un seul membre, 30 min"):
        keys("Right", "o")
        sees("‹ bob ›", "Les autres ne gagnent aucun accès")
        keys("Left", "Enter")
        sees("Ouvert : jeux (bob)", "bloqué")
        t.assertTrue(1700 < only_opening("jeux", "bob") <= 1800)
        bob.wait_until_succeeds(http(8080), timeout=30)
        keys("f")
        sees("Fermé : jeux (bob)")
        t.assertEqual(openings("jeux"), [])

    with subtest("ouvrir jusqu'au redémarrage, ou pour une seule autorisation"):
        keys("Left", "o", "Right", "Right", "Enter")
        sees("Ouvert : jeux", "redémarrage")
        t.assertIsNone(only_opening("jeux"))
        keys("f")
        sees("Fermé : jeux")
        keys("Right", "Down", "Down", "o", "Enter")
        sees("Ouvert : jeux (TCP 8080 pour tous)")
        bob.wait_until_succeeds(http(8080), timeout=30)
        keys("f")
        sees("Fermé : jeux (TCP 8080 pour tous)")
        bob.fail(http(8080))

    with subtest("une durée libre s'écrit comme avec --for, et une erreur reste dans la fenêtre"):
        go_to("jeux")
        keys("o", "3", "x", "Enter")
        sees("Durée invalide : 3x")
        keys("BSpace", "BSpace", "1", "h", "3", "0", "Enter")
        sees("Ouvert : jeux", "1 h 29 min")
        t.assertTrue(5300 < only_opening("jeux") <= 5400)

    with subtest("prolonger ajoute du temps sans couper la connexion en cours"):
        start_drip()
        keys("o")
        sees("Prolonger : jeux", "(•) 30 min")
        t.assertNotIn("jusqu'au redémarrage", screen())
        keys("Enter")
        sees("Prolongé : jeux", "1 h 59 min")
        t.assertTrue(7000 < only_opening("jeux") <= 7200)
        t.assertTrue(drip_moves())
        keys("f")
        sees("Fermé : jeux")

    with subtest("une ouverture qui se termine s'affiche seule"):
        keys("o", "1", "2", "s", "Enter")
        sees("Ouvert : jeux")
        start_drip()
        sees("○ jeux  éteint", timeout=30)
        t.assertFalse(drip_moves())

    with subtest("un changement fait ailleurs s'affiche tout de suite"):
        run("open jeux --member bob --for 50min")
        sees("ouvert en partie", "49 min", timeout=5)
        run("group add nouveau", "permission add nouveau in tcp 8080")
        sees("nouveau", timeout=5)
        run("group remove nouveau", "lockdown")
        sees("COUPURE D'URGENCE", timeout=5)
        sees_no("nouveau", timeout=5)
        run("lockdown --lift", user="root")
        sees_no("COUPURE D'URGENCE", timeout=5)

    with subtest("au repos, l'interface ne consomme presque rien et laisse loquetd arrêté"):
        pid = pc.succeed("pgrep -x loquet").strip()
        def usage():
            fields = pc.succeed(f"cat /proc/{pid}/stat").rsplit(")", 1)[1].split()
            wakeups = pc.succeed(f"awk '/^voluntary/ {{ print $2 }}' /proc/{pid}/status")
            return (int(fields[11]) + int(fields[12])) * 10, int(wakeups)
        def loquetd(field):
            return pc.succeed(f"systemctl show -P {field} loquetd.service").strip()
        for state in ["tout est fermé", "un décompte est affiché"]:
            if state != "tout est fermé":
                run("open jeux")
                sees("1 h 59 min", timeout=5)
            pc.wait_until_succeeds(
                "test \"$(systemctl show -P ActiveState loquetd.service)\" = inactive", timeout=60
            )
            last_start = loquetd("ExecMainStartTimestampMonotonic")
            before = usage()
            pc.sleep(180)
            after = usage()
            t.assertEqual(loquetd("ActiveState"), "inactive")
            t.assertEqual(loquetd("ExecMainStartTimestampMonotonic"), last_start)
            print(
                f"MESURE {state} : {after[0] - before[0]} ms de processeur"
                f" et {after[1] - before[1]} réveils en 180 s"
            )
            t.assertLess(after[0] - before[0], 1800)
        memory = pc.succeed(f"grep -E '^(Rss|Pss|Private_Dirty):' /proc/{pid}/smaps_rollup")
        print("MESURE mémoire :", " ".join(memory.split()))
        run("close jeux")

    with subtest("! propose la coupure depuis tous les écrans, et Échap n'y touche pas"):
        go_to("jeux")
        for screen_keys, text in [([], "GROUPES"), (["Right"], "▸ ○ bob"), (["o"], "Ouvrir : jeux"), (["?"], "Aide")]:
            keys(*screen_keys)
            sees(text)
            keys("!")
            sees("Couper tout de suite")
            keys("Escape")
            sees_no("Couper tout de suite")
            t.assertFalse(status()["lockdown"])
            keys("Escape", "Escape", "Left")

    with subtest("la coupure confirmée arrête tout et reste visible"):
        keys("o", "Enter")
        sees("Ouvert : jeux")
        start_drip()
        bob.succeed(http(80))
        keys("o")
        cut()
        sees("toujours")
        capture("coupure")
        t.assertFalse(drip_moves())
        nothing_passes()
        keys("o")
        sees("Lève-la d'abord", "COUPURE D'URGENCE")
        keys("?")
        sees("COUPURE D'URGENCE", "Aide")
        keys("Escape")

    with subtest("sans bureau, le mot de passe est demandé dans le terminal, et un refus s'affiche"):
        keys("!")
        asks_password()
        sees("Loquet a besoin de ton mot de passe", "lever la coupure")
        t.assertEqual(terminal("alternate_on"), "0")
        keys("faux", "Enter")
        sees("Erreur", "Mot de passe non donné ou refusé", "COUPURE D'URGENCE")
        t.assertEqual(terminal("alternate_on"), "1")
        nothing_passes()

    with subtest("Ctrl+C abandonne la question, pas l'interface"):
        keys("!")
        asks_password()
        keys("C-c")
        sees("Demande de mot de passe annulée", "COUPURE D'URGENCE")
        nothing_passes()

    with subtest("avec le bon mot de passe, la coupure est levée"):
        keys("!")
        asks_password()
        keys("secret", "Enter")
        sees("Coupure levée", "permanent")
        sees_no("COUPURE D'URGENCE")
        bob.wait_until_succeeds(http(80), timeout=30)
        bob.fail(http(8080))
        quit()

    with subtest("le terminal est rendu comme avant, quelle que soit la sortie"):
        start_tui()
        keys("C-c")
        is_restored()
        for signal in ["TERM", "HUP", "INT"]:
            start_tui()
            keys("o")
            pc.succeed(f"pkill -{signal} -x loquet")
            is_restored()
        # Pendant la question, dont pkttyagent a coupé l'écho.
        start_tui()
        go_to("admin")
        keys("o", "Enter")
        asks_password()
        pc.succeed("pkill -TERM -x loquet")
        is_restored()

    with subtest("avec un agent graphique, l'interface reste là pendant la question"):
        pc.succeed("systemctl --user --machine=owner@.host start agent")
        pc.wait_for_file("/tmp/agent", timeout=30)

        start_tui()
        go_to("admin")
        sees("▲ sensible")
        keys("o")
        sees("Accès sensible (Flux)", "8 h au maximum")
        t.assertNotIn("jusqu'au redémarrage", screen())
        capture("sensible")
        keys("Enter")
        sees("dans une autre fenêtre")
        pc.wait_until_succeeds("grep open-sensitive /tmp/asked", timeout=15)
        t.assertEqual(terminal("alternate_on"), "1")
        bob.fail(http(3500))
        pc.succeed("touch /tmp/password")
        sees("Ouvert : admin")
        bob.wait_until_succeeds(http(3500), timeout=30)
        keys("f")
        sees("Fermé : admin")
        bob.fail(http(3500))

    with subtest("Échap annule la question"):
        pc.succeed("rm -f /tmp/password /tmp/asked /tmp/cancelled")
        keys("o", "Enter")
        pc.wait_until_succeeds("grep open-sensitive /tmp/asked", timeout=15)
        sees("dans une autre fenêtre")
        keys("Escape")
        sees("Demande de mot de passe annulée")
        pc.wait_until_succeeds("test -e /tmp/cancelled", timeout=15)
        t.assertEqual(openings("admin"), [])

    with subtest("au-delà de 8 h, un accès sensible est refusé sans perdre ce qui est tapé"):
        keys("o", "9", "h", "Enter")
        sees("libre : 9h", "✗ Accès sensible : Flux")
        keys("Escape")

    with subtest("! coupe pendant que le mot de passe est demandé"):
        pc.succeed("rm -f /tmp/asked")
        keys("o", "Enter")
        pc.wait_until_succeeds("grep open-sensitive /tmp/asked", timeout=15)
        cut()
        pc.succeed("touch /tmp/password")
        pc.sleep(3)
        nothing_passes()
        t.assertEqual(openings("admin"), [])

    with subtest("la coupure se lève aussi par l'agent graphique"):
        pc.succeed("rm -f /tmp/password /tmp/asked")
        keys("!")
        sees("Seuls les groupes permanents seront rouverts")
        pc.wait_until_succeeds("grep lift-lockdown /tmp/asked", timeout=15)
        pc.succeed("touch /tmp/password")
        sees("Coupure levée")
        bob.wait_until_succeeds(http(80), timeout=30)

    with subtest("un groupe permanent se ferme et se rouvre sans limite"):
        go_to("web")
        keys("o")
        sees("déjà ouvert, sans limite")
        keys("f")
        sees("Fermé : web", "jusqu'à sa réouverture")
        bob.fail(http(80))
        keys("o")
        sees("« web » est rouvert")
        bob.wait_until_succeeds(http(80), timeout=30)

    with subtest("un panneau à la fois quand c'est étroit"):
        tmux("resize-window", "-x", "60", "-y", "20")
        go_to("jeux")
        sees_no("MEMBRES")
        sees("GROUPES")
        keys("Right")
        sees("MEMBRES", "bob")
        sees_no("GROUPES")

    with subtest("trop petit : un message, mais couper, lever et quitter marchent"):
        tmux("resize-window", "-x", "38", "-y", "8")
        sees("trop petite : 38×8", "40×12")
        keys("o", "Enter", "f")
        t.assertEqual(openings("jeux"), [])
        keys("!")
        sees("Tout couper, sauf Mes PC ?")
        keys("Enter")
        sees("■ COUPÉ")
        nothing_passes()
        keys("!")
        sees_no("■ COUPÉ")
        t.assertFalse(status()["lockdown"])
        quit()
        tmux("resize-window", "-x", "100", "-y", "30")

    with subtest("une panne de loquetd s'affiche sans quitter l'interface"):
        start_tui()
        go_to("jeux")
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        keys("f")
        sees("Erreur", "Loquet ne répond pas")
        keys("!", "Enter")
        sees("LA COUPURE A ÉCHOUÉ")
        pc.succeed("systemctl start loquetd.socket")
        pc.sleep(5)
        keys("Escape", "o", "Enter")
        sees("Ouvert : jeux")
        sees_no("Loquet ne répond pas")
        run("close jeux")
        quit()

    with subtest("un nom ne peut ni commander ni tromper le terminal"):
        code, _ = pc.execute("loquet group add \"$(printf 'a\\033[2Jb')\"")
        t.assertEqual(code, 1)
        pc.succeed("LANG=fr_FR.UTF-8 loquet group add \"$(printf 'zz\\u202etrevuo')\"")
        start_tui()
        sees("zz")
        t.assertNotIn("‮", screen())
        quit()
        pc.succeed("LANG=fr_FR.UTF-8 loquet group remove \"$(printf 'zz\\u202etrevuo')\"")

    with subtest("l'interface existe aussi en anglais"):
        start_tui("en_US")
        sees("GROUPS", "Own devices", "always open")
        go_to("jeux")
        keys("o")
        sees("Who", "all members", "until reboot")
        keys("Enter")
        sees("Opened: jeux")
        keys("f", "!")
        sees("Cut all access right now")
        keys("Escape")
        quit()

    with subtest("sans loquetd, la commande explique et rend 1"):
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        tmux("send-keys", "LANG=fr_FR.UTF-8 loquet; echo code=$?", "Enter")
        sees("Loquet ne répond pas", "code=1")
  '';
}
