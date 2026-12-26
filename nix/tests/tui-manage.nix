# Gérer groupes, membres, services et liens sans quitter l'interface. On tape des touches,
# puis on vérifie avec `loquet status --json` et du vrai trafic.
{ lib, loquetModule }:

let
  common = import ./tui-common.nix { inherit lib loquetModule; };
  inherit (common.wireguard) addresses endpoint keys;
in
{
  name = "loquet-tui-manage";

  inherit (common) nodes;

  testScript = common.helpers + ''
    KEY, SERVER = "${keys.pc.private}", "${keys.server.public}"

    CONFIG = f"""\
    [Interface]
    PrivateKey = {KEY}
    Address = ${addresses.pc}/24
    DNS = 192.0.2.53
    PostUp = touch /tmp/hook

    [Peer]
    PublicKey = {SERVER}
    Endpoint = ${endpoint}
    AllowedIPs = 0.0.0.0/0
    """

    def group(name):
        return next((g for g in status()["groups"] if g["name"] == name), None)

    def member(group_name, name):
        return next((m for m in group(group_name)["members"] if m["name"] == name), None)

    def devices(name):
        return {d["name"]: d["addresses"] for d in member("jeux", name)["devices"]}

    def write(text):
        tmux("send-keys", "-l", text)
        time.sleep(0.3)

    def erase(count):
        keys(*["BSpace"] * count)

    def paste(text):
        """Comme un terminal : le texte arrive entouré, s'il le demande."""
        pc.succeed("rm -f /tmp/pasted")
        pc.succeed(f"printf %b {shlex.quote(text)} > /tmp/pasted; chmod 644 /tmp/pasted")
        tmux("load-buffer", "/tmp/pasted")
        tmux("paste-buffer", "-p", "-r")
        time.sleep(0.3)

    def pick(label):
        """Choisit une ligne d'un menu, ou du volet de droite."""
        keys("Home")
        for _ in range(30):
            if any("▸" in line and label in line.split("▸")[-1] for line in screen().splitlines()):
                return
            keys("Down")
        raise AssertionError(f"{label} introuvable :\n" + screen())

    def add(label):
        keys("a")
        sees("Ajouter")
        pick(label)
        keys("Enter")

    def row(group_name, label):
        go_to(group_name)
        keys("Right", *["Up"] * 12)
        pick(label)

    def store(name, content):
        path = f"/home/owner/{name}"
        pc.succeed(f"printf %s {shlex.quote(content)} > '{path}'; chown owner '{path}'")

    def no_secret():
        shown = "".join(screen().split())
        for start in range(0, len(KEY) - 8):
            t.assertNotIn(KEY[start:start + 8], shown)

    log_in()
    pc.succeed("systemctl --user --machine=owner@.host start agent", "touch /tmp/password")
    pc.wait_for_file("/tmp/agent", timeout=30)
    start_tui()

    with subtest("les touches de gestion sont annoncées"):
        sees("a ajouter", "m modifier", "s supprimer", "t tester", "Services", "Liens")
        keys("?")
        sees("ajouter, modifier, supprimer", "tester si un membre joint un port")
        keys("Escape")

    with subtest("créer un groupe : une erreur garde ce qui est tapé"):
        add("Nouveau groupe")
        sees("Il est créé éteint")
        keys("Enter")
        sees("À remplir : Nom")
        write("web")
        keys("Enter")
        sees("Le groupe « web » existe déjà", "web")
        erase(3)
        write("été 🎲 q")
        sees("été 🎲 q")
        keys("Enter")
        sees("Groupe « été 🎲 q » créé, éteint", "Groupe limité")
        t.assertFalse(group("été 🎲 q")["active"])

    with subtest("renommer, en corrigeant au milieu du texte"):
        keys("m")
        pick("Renommer")
        keys("Enter")
        sees("Renommer « été 🎲 q »")
        erase(7)
        write("jux")
        keys("Left", "Left")
        write("e")
        keys("Home", "Delete", "End")
        write("j")
        keys("Home")
        write("j")
        keys("End", "BSpace", "Enter")
        sees("« été 🎲 q » s'appelle maintenant « jeux »")
        t.assertEqual([g["name"] for g in status()["groups"]], ["jeux", "web"])

    with subtest("un texte collé n'agit pas, même avec des séquences de terminal"):
        go_to("jeux")
        paste("q!\n")
        sees("GROUPES")
        t.assertFalse(status()["lockdown"])
        add("Nouveau groupe")
        paste("a\\033[2Jb!q\\n")
        sees("[2Jb!q", "Nouveau groupe")
        keys("Escape")
        t.assertEqual(len(status()["groups"]), 2)

    with subtest("ajouter un membre annonce puis demande le mot de passe"):
        go_to("jeux")
        add("Nouveau membre")
        sees("Déjà connus de Loquet : bob")
        write("carol")
        sees("Ton mot de passe sera demandé")
        keys("Enter")
        sees("« carol » est membre de « jeux »")
        pc.succeed("grep add-member /tmp/asked")
        add("Nouveau membre")
        write("bob")
        keys("Enter")
        sees("« bob » est membre de « jeux »")
        t.assertEqual([m["name"] for m in group("jeux")["members"]], ["bob", "carol"])

    with subtest("un mot de passe refusé rend ce qui était tapé"):
        pc.succeed("rm /tmp/password")
        add("Nouveau membre dans")
        write("dave")
        keys("Enter")
        sees("dans une autre fenêtre")
        keys("Escape")
        sees("Demande de mot de passe annulée", "dave")
        t.assertIsNone(member("jeux", "dave"))
        keys("Escape")
        pc.succeed("touch /tmp/password")

    with subtest("les appareils et leurs adresses"):
        row("jeux", "bob")
        add("Nouvel appareil de « bob »")
        write("portable")
        keys("Tab")
        write("10.90.0")
        keys("Enter")
        sees("Adresse IP invalide : 10.90.0", "portable")
        erase(7)
        write(PC)
        keys("Enter")
        sees("adresse de ce PC", "portable")
        erase(len(PC))
        write(f"{BOB}, 10.90.0.77")
        keys("Enter")
        sees("Appareil « portable » enregistré")
        t.assertEqual(devices("bob"), {"portable": [BOB, "10.90.0.77"]})

        row("jeux", "bob")
        add("Nouvel appareil de « bob »")
        write("tour")
        keys("Tab")
        write("10.90.0.78")
        keys("Enter")
        sees("Appareil « tour » enregistré")

        def device_menu(name):
            row("jeux", "bob")
            keys("Enter")
            sees("Noms simples")
            pick(f"« {name} »")
            keys("Enter")
            sees(f"bob · {name}")

        device_menu("tour")
        pick("appareil principal")
        keys("Enter")
        sees("Le nom « bob » mène maintenant à « tour »")
        names = [n for n in status()["names"] if n["member"] == "bob" and not n["device"]]
        t.assertEqual(names[0]["primary"], "tour")
        device_menu("tour")
        pick("Renommer")
        keys("Enter")
        erase(4)
        write("fixe")
        keys("Enter")
        sees("« tour » s'appelle maintenant « fixe »")
        device_menu("portable")
        pick("Retirer 10.90.0.77")
        keys("Enter")
        sees("Confirmer", "Retirer 10.90.0.77 de l'appareil « portable »")
        keys("Enter")
        sees("10.90.0.77 retirée")
        device_menu("fixe")
        pick("Ajouter une adresse")
        keys("Enter")
        write("10.90.0.79")
        keys("Enter")
        sees("Appareil « fixe » enregistré")
        t.assertEqual(devices("bob"), {"fixe": ["10.90.0.78", "10.90.0.79"], "portable": [BOB]})
        device_menu("fixe")
        pick("Retirer l'appareil")
        keys("Enter", "Enter")
        sees("Appareil « fixe » retiré")
        t.assertEqual(devices("bob"), {"portable": [BOB]})

    with subtest("autoriser un port, et savoir pourquoi il ne passe pas"):
        go_to("jeux")
        add("Nouvelle autorisation pour « jeux »")
        pick("Un port ou une plage TCP")
        keys("Enter")
        sees("tous les membres", "entrant, vers ce PC")
        write("99999")
        keys("Enter")
        sees("Port invalide : 99999")
        erase(5)
        write("8080")
        keys("Enter")
        sees("Autorisé : TCP 8080 pour tous")
        t.assertEqual(group("jeux")["incoming"]["only"]["tcp"], [{"from": 8080, "to": 8080}])

        def ask(port):
            row("jeux", "bob")
            keys("t")
            sees("Tester un accès", "‹ bob ›")
            write(port)
            keys("Enter")

        ask("8080")
        sees("Non : bob ne peut pas joindre TCP 8080", "Le groupe « jeux » est éteint")
        capture("test")
        bob.fail(http(8080))
        keys("Enter")
        go_to("jeux")
        keys("o", "Enter")
        sees("Ouvert : jeux")
        bob.wait_until_succeeds(http(8080), timeout=30)
        ask("8080")
        sees("Oui : bob peut joindre TCP 8080")
        keys("Enter")
        ask("3500")
        sees("Aucune autorisation d'un groupe ouvert ne donne ce port")
        keys("Enter")

    with subtest("une seule autorisation d'un seul membre se prolonge et se ferme à part"):
        run("close jeux", "permission add jeux in tcp 3500", "open jeux --member bob in tcp 3500 --for 5min")
        run("open jeux --member bob in tcp 8080 --for 10min")
        row("jeux", "bob")
        keys("Enter")
        pick("Prolonger « TCP 8080 pour bob »")
        keys("Enter")
        sees("Prolonger : jeux", "(•) 30 min")
        keys("Enter")
        sees("Prolongé : jeux (TCP 8080 pour bob)")
        left = {o["permission"]["target"]["ports"][1]["from"]: o["seconds_left"] for o in group("jeux")["openings"]}
        t.assertTrue(2300 < left[8080] <= 2400 and left[3500] <= 300, left)
        keys("Enter")
        pick("Fermer « TCP 3500 pour bob »")
        keys("Enter")
        sees("Fermé : jeux (TCP 3500 pour bob)")
        bob.fail(http(3500))
        bob.wait_until_succeeds(http(8080), timeout=30)
        run("permission remove jeux in tcp 3500")

    with subtest("écrire le code NixOS d'un groupe, le même que celui de la commande"):
        go_to("jeux")
        keys("m")
        pick("Le garder dans NixOS")
        keys("Enter")
        sees("~/loquet-jeux.nix", "aucune clé")
        keys("Enter")
        sees("Écrit dans /home/owner/loquet-jeux.nix", "Importe ce fichier")
        capture("export")
        keys("Enter")
        run("export-nix jeux > /tmp/attendu.nix")
        pc.succeed("diff /tmp/attendu.nix /home/owner/loquet-jeux.nix")
        go_to("jeux")
        keys("m")
        pick("Le garder dans NixOS")
        keys("Enter", "Enter")
        sees("existe déjà", "~/loquet-jeux.nix")
        keys("Escape")

    with subtest("un accès sensible est signalé avant de valider, même dans une plage"):
        before = group("jeux")["incoming"]
        go_to("jeux")
        keys("f")
        sees("Fermé : jeux")
        add("Nouvelle autorisation pour « jeux »")
        pick("Un port ou une plage TCP")
        keys("Enter")
        write("3700-3800")
        sees("▲ Accès sensible : T3 Code")
        capture("sensible")
        t.assertEqual(group("jeux")["incoming"], before)
        keys("Tab")
        write("T3 Code")
        sees_no("▲ Accès sensible : T3 Code")
        keys("Enter")
        sees("Autorisé : TCP 3700-3800")
        ranges = group("jeux")["incoming"]["only"]["tcp"]
        t.assertIn({"from": 3700, "to": 3772}, ranges)
        t.assertIn({"from": 3774, "to": 3800}, ranges)

    with subtest("les services : créer, compléter, marquer, choisir dans le catalogue"):
        go_to("Services")
        sees("SERVICES", "Minecraft", "fourni", "▲ sensible")
        add("Nouveau service")
        write("Flux vidéo")
        keys("Tab")
        write("3500 3510-3520")
        keys("Enter")
        sees("Service « Flux vidéo » enregistré", "ajouté par toi")
        capture("services")
        keys("m")
        pick("Retirer TCP 3510-3520")
        keys("Enter")
        sees("Retirer ces ports")
        keys("Enter")
        sees("Service « Flux vidéo » enregistré")
        t.assertIn("Flux vidéo (TCP 3500)", run("service list").splitlines())
        keys("m")
        pick("Ajouter des ports")
        keys("Enter", "Tab")
        write("5000")
        keys("Enter")
        sees("TCP 3500, UDP 5000")
        go_to("jeux")
        add("Nouvelle autorisation pour « jeux »")
        pick("Flux vidéo")
        keys("Enter")
        sees("Autoriser « jeux » · Flux vidéo")
        keys("Enter")
        sees("Autorisé : Flux vidéo pour tous")
        keys("Left", "o", "Enter")
        sees("Ouvert : jeux")
        bob.wait_until_succeeds(http(3500), timeout=30)
        row("Services", "Flux vidéo")
        keys("s", "Enter")
        sees("Ce service est encore autorisé dans : jeux")

    with subtest("retirer une autorisation demande confirmation, puis coupe"):
        row("jeux", "Flux vidéo")
        keys("s")
        sees("Retirer l'autorisation « Flux vidéo pour tous »")
        keys("Escape")
        bob.succeed(http(3500))
        keys("s", "Enter")
        sees("Plus autorisé : Flux vidéo")
        bob.fail(http(3500))
        bob.succeed(http(8080))
        go_to("jeux")
        keys("f")
        sees("Fermé : jeux")
        row("Services", "Flux vidéo")
        keys("m")
        pick("Marquer comme sensible")
        keys("Enter")
        sees("est maintenant un accès sensible")
        pc.succeed("rm -f /tmp/asked")
        keys("m")
        pick("Ne plus traiter comme sensible")
        keys("Enter")
        sees("n'est plus un accès sensible")
        pc.succeed("grep unmark /tmp/asked")
        keys("s", "Enter")
        sees("Service « Flux vidéo » supprimé")
        t.assertNotIn("Flux", run("service list"))

    with subtest("le sens sortant, pour un seul membre ou pour tous"):
        row("jeux", "bob")
        add("Nouvelle autorisation pour « bob »")
        pick("Un port ou une plage UDP")
        keys("Enter")
        sees("‹ bob ›")
        write("5001")
        keys("Up", "Right")
        sees("sortant, vers chez eux")
        keys("Enter")
        sees("Autorisé : UDP 5001 en sortie pour bob")
        t.assertEqual(member("jeux", "bob")["outgoing"]["udp"], [{"from": 5001, "to": 5001}])
        go_to("jeux")
        add("Nouvelle autorisation pour « jeux »")
        pick("Un port ou une plage TCP")
        keys("Enter")
        write("80")
        keys("Up", "Right")
        sees("ce premier port sortant le remplace")
        keys("Enter")
        sees("Autorisé : TCP 80 en sortie")
        t.assertEqual(group("jeux")["outgoing"]["only"]["tcp"], [{"from": 80, "to": 80}])
        go_to("jeux")
        add("Nouvelle autorisation pour « jeux »")
        pick("Tout, en sortie")
        keys("Enter", "Enter")
        sees("Autorisé : tout en sortie")
        t.assertEqual(group("jeux")["outgoing"], "all")

    with subtest("ce que déclare NixOS est en lecture seule, et dit où le changer"):
        before = group("web")
        for key in ["m", "s", "a"]:
            go_to("web")
            keys(key)
            sees("services.loquet.groups")
        t.assertNotIn("Nouveau membre", screen())
        keys("Escape")
        row("web", "bob")
        keys("Enter")
        sees(f"Appareil « laptop » : {BOB}", "services.loquet.groups")
        keys("Enter")
        row("web", "bob")
        keys("s")
        sees("services.loquet.groups")
        row("Liens", "wg-friends")
        keys("s")
        sees("modifie services.loquet.links")
        t.assertEqual(group("web"), before)
        row("Services", "SSH")
        keys("s")
        sees("fourni avec Loquet")

    with subtest("un fichier mal formé n'est jamais montré"):
        store("mauvais.conf", CONFIG.replace("PrivateKey = ", ""))
        go_to("Liens")
        add("Importer un lien WireGuard")
        write("~/absent.conf")
        keys("Enter")
        sees("absent.conf : ")
        keys("Home", *["Delete"] * 13)
        write("/home/owner")
        keys("Enter")
        sees("/home/owner n'est pas un fichier")
        erase(11)
        write("~/absent.conf")
        keys("Home", "Right", "Right", *["Delete"] * 6)
        write("mauvais")
        keys("Enter")
        sees("Ligne 2 illisible", "~/mauvais.conf")
        no_secret()
        keys("Escape")

    with subtest("importer : le résumé d'abord, jamais la clé, et l'original gardé par défaut"):
        store("box!.conf", CONFIG)
        add("Importer un lien WireGuard")
        sees("coupe tout, même ici")
        write("/home/owner/box")
        keys("!")
        sees("Couper tout de suite", "écrire « ! »")
        keys("Tab")
        sees_no("Couper tout de suite")
        write(".conf")
        sees("/home/owner/box!.conf")
        keys("Enter")
        sees("ne peut pas être le nom d'un lien", "/home/owner/box!.conf")
        keys("Tab")
        write("box")
        keys("Enter")
        sees("Importer « lq-box »", "Gardé", "Retiré", "DNS", "PostUp", "jamais exécutée")
        no_secret()
        capture("import")
        t.assertNotIn("lq-box", run("link list"))
        keys("Enter")
        sees("Le fichier d'origine", "contient toujours la clé en clair")
        keys("Enter")
        sees("lq-box", "importé")
        no_secret()
        pc.succeed("test -s '/home/owner/box!.conf'")
        t.assertIn("lq-box (${addresses.pc}, ${endpoint})", run("link list"))
        t.assertIn("wg-friends (${addresses.pc}, ${endpoint}), NixOS", run("link list"))

        store("autre.conf", CONFIG)
        add("Importer un lien WireGuard")
        paste("/home/owner/autre.conf\\n")
        keys("Tab")
        write("box")
        keys("Enter", "Enter")
        sees("Le lien « lq-box » existe déjà", "/home/owner/autre.conf")
        erase(3)
        keys("Enter", "Enter")
        sees("Le fichier d'origine")
        pick("Le supprimer")
        keys("Enter")
        sees("Fichier supprimé")
        pc.fail("test -e /home/owner/autre.conf")
        pc.fail("test -e /tmp/hook")

    with subtest("choisir un lien, puis en supprimer un"):
        t.assertEqual(group("jeux")["link"], "wg-friends")
        go_to("jeux")
        keys("m")
        pick("Choisir le lien")
        keys("Enter")
        sees("‹ wg-friends ›")
        keys("Right")
        sees("‹ lq-autre ›")
        keys("Enter")
        sees("« jeux » passe maintenant par « lq-autre »")
        t.assertEqual(group("jeux")["link"], "lq-autre")
        row("Liens", "lq-autre")
        keys("s")
        sees("Supprimer le lien « lq-autre » et sa clé")
        keys("Enter")
        sees("Lien « lq-autre » supprimé")
        t.assertNotIn("lq-autre", run("link list"))
        go_to("jeux")
        keys("o")
        sees("Choisis-le : touche « m » sur le groupe")

    with subtest("« ! » coupe depuis un champ, et s'écrit pendant la coupure"):
        add("Nouveau groupe")
        write("abc")
        keys("!")
        sees("Couper tout de suite")
        keys("Escape")
        sees("abc", "Nouveau groupe")
        keys("!", "Enter")
        sees("COUPURE D'URGENCE :")
        bob.fail(http(80))
        add("Nouveau groupe")
        write("hop!")
        sees("hop!", "Pour lever la coupure")
        keys("Enter")
        sees("Groupe « hop! » créé")
        t.assertTrue(status()["lockdown"])
        keys("!")
        sees("Coupure levée")
        bob.wait_until_succeeds(http(80), timeout=30)

    with subtest("retirer un membre rappelle de supprimer sa config sur le serveur"):
        row("jeux", "carol")
        keys("s")
        sees("Retirer « carol » de « jeux »")
        t.assertIsNotNone(member("jeux", "carol"))
        keys("Enter")
        sees("À faire en dehors de Loquet", "supprimer la config de « carol »")
        # Une touche en trop ne le fait pas disparaître.
        keys("Down", "x")
        sees("supprimer la config de « carol »")
        capture("rappel")
        keys("Enter")
        sees_no("À faire en dehors de Loquet")
        t.assertIsNone(member("jeux", "carol"))

    with subtest("supprimer un groupe, après confirmation"):
        go_to("jeux")
        keys("s")
        sees("Supprimer le groupe « jeux »")
        keys("Escape")
        t.assertIsNotNone(group("jeux"))
        keys("s", "Enter")
        sees("supprimer la config de « bob »")
        keys("Enter")
        sees("Groupe « jeux » supprimé")
        t.assertIsNone(group("jeux"))

    with subtest("dans une petite fenêtre, tout reste utilisable"):
        for width, height in [(60, 20), (40, 12)]:
            tmux("resize-window", "-x", str(width), "-y", str(height))
            time.sleep(1)
            go_to("hop!")
            add("Nouvelle autorisation pour")
            pick("Un port ou une plage TCP")
            keys("Enter")
            write("22")
            sees("▲ Accès sensible : SSH", "Entrée valider")
            capture(f"{width}×{height}")
            keys("Escape")
        # Une touche juste après un changement de taille n'est pas perdue.
        tmux("resize-window", "-x", "100", "-y", "30")
        time.sleep(1)
        keys("?")
        sees("Aide")
        keys("Escape")

    with subtest("une panne de loquetd garde ce qui est tapé"):
        add("Nouveau groupe")
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        write("perdu")
        keys("Enter")
        sees("Loquet ne répond pas", "perdu")
        pc.succeed("systemctl start loquetd.socket")
        keys("Enter")
        sees("Groupe « perdu » créé")
        quit()
        pc.fail("grep -raF ${keys.pc.private} /var/lib/loquet")
  '';
}
