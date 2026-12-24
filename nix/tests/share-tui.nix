# Partager depuis l'interface : glisser un fichier dans le terminal, choisir avec qui, donner
# l'adresse, puis prolonger et arrêter. Vérifié avec de vrais téléchargements.
{ lib, loquetModule }:

let
  common = import ./tui-common.nix { inherit lib loquetModule; };
in
{
  name = "loquet-share-tui";

  inherit (common) nodes;

  testScript = common.helpers + ''
    NAME = "l'été à la mer.html"
    URL = f"http://{PC}:8000/l%27%C3%A9t%C3%A9%20%C3%A0%20la%20mer.html"

    def shares():
        return status().get("shares", [])

    def fetch(url):
        return f"curl -sf --noproxy '*' -m 3 '{url}'"

    def paste(text):
        """Comme un terminal où l'on glisse un fichier : le texte arrive entouré."""
        pc.succeed(f"printf %s {shlex.quote(text)} > /tmp/pasted; chmod 644 /tmp/pasted")
        tmux("load-buffer", "/tmp/pasted")
        tmux("paste-buffer", "-p", "-r")
        time.sleep(0.3)

    def write(text):
        tmux("send-keys", "-l", text)
        time.sleep(0.3)

    log_in()
    pc.succeed(
        f"cd /home/owner; echo '<h1>Maquette</h1>' > {shlex.quote(NAME)}",
        "mkdir -p '/home/owner/Mes photos'; echo plage > '/home/owner/Mes photos/plage.txt'",
        "chown -R owner /home/owner/*",
    )
    start_tui()

    with subtest("la touche et l'aide sont là, et la page est vide"):
        sees("p partager", "Partages")
        keys("?")
        sees("partager un fichier, ou le glisser ici")
        keys("Escape")
        go_to("Partages")
        sees("PARTAGES", "Aucun partage en cours")
        keys("o")
        sees("« p » pour partager")

    with subtest("glisser un fichier : espaces, accents et apostrophe, comme l'écrit chaque terminal"):
        go_to("web")
        for dropped in [
            # GNOME Terminal, foot, kitty et Konsole
            "'/home/owner/l'\\'''été à la mer.html' ",
            # Alacritty
            "/home/owner/l'été à la mer.html ",
            "/home/owner/l\\'été\\ à\\ la\\ mer.html",
            "file:///home/owner/l'%C3%A9t%C3%A9%20%C3%A0%20la%20mer.html\r\n",
        ]:
            paste(dropped)
            sees("Partager", f"/home/owner/{NAME}", "Chemin", "le groupe web", "2h")
            keys("Escape")
            sees_no("Chemin")

    with subtest("ce qui n'est pas un seul fichier est expliqué, sans rien faire"):
        paste("'/home/owner/a' '/home/owner/b'\n")
        sees("2 fichiers glissés")
        paste("q!\n")
        sees("n'est pas un chemin")
        t.assertFalse(status()["lockdown"])
        paste("'/home/owner/perdu.html'")
        sees("Partager")
        keys("Enter")
        sees("Il n'y a rien ici : /home/owner/perdu.html")
        # Un autre fichier glissé remplace le chemin.
        keys("Up")
        paste("/home/owner")
        keys("Enter")
        sees("ni un dossier personnel entier")
        paste("'/a' '/b' '/c'")
        sees("3 fichiers glissés")
        keys("Escape")
        t.assertEqual(shares(), [])

    with subtest("choisir avec qui et combien de temps donne l'adresse"):
        keys("Escape")
        paste(f"/home/owner/{NAME} ")
        sees("Partager")
        # Le chemin est rempli : on est déjà sur la personne. « bob » est avant son groupe.
        keys("Left")
        sees("‹ bob ›")
        keys("Tab", *["BSpace"] * 2)
        write("1x")
        keys("Enter")
        sees("Durée invalide")
        keys("BSpace")
        write("h")
        capture("partage")
        keys("Enter")
        sees("est partagé avec bob", "sans ses images ni ses styles", f"http://{PC}:8000/", "Le partage continue", timeout=60)
        capture("partagé")
        t.assertEqual(bob.succeed(fetch(URL)), "<h1>Maquette</h1>\n")
        [share] = shares()
        t.assertTrue(3500 < share["seconds_left"] <= 3600)
        t.assertEqual(share["with"], {"member": "bob"})
        keys("Enter")

    with subtest("le partage apparaît, avec le temps qui reste, et ses adresses reviennent"):
        sees("PARTAGES", "bob", "59 min", f"http://{PC}:8000")
        keys("Enter")
        sees("Prolonger", "Arrêter le partage", f"/home/owner/{NAME}")
        capture("menu")
        keys("Escape")

    with subtest("prolonger"):
        keys("o")
        sees("Prolonger", "30min")
        keys("Enter")
        sees("Partage prolongé", "1 h 29")
        t.assertTrue(5200 < shares()[0]["seconds_left"] <= 5400)

    with subtest("le partage survit à l'interface et au terminal"):
        quit()
        bob.succeed(fetch(URL))
        start_tui()
        go_to("Partages")
        keys("Right")
        sees("bob", "1 h")

    with subtest("un dossier au chemin tapé, avec un groupe"):
        go_to("web")
        keys("p")
        sees("Partager", "~/Images/vacances")
        write("~/Mes photos")
        keys("Enter")
        sees("« Mes photos » est partagé avec le groupe web", timeout=60)
        t.assertIn("plage.txt", bob.succeed(fetch(f"http://{PC}:8001/")))
        keys("Enter")
        t.assertEqual(len(shares()), 2)

    with subtest("arrêter, d'une touche ou avec le menu"):
        sees("PARTAGES")
        keys("f")
        sees("« Mes photos » n'est plus partagé")
        bob.fail(fetch(f"http://{PC}:8001/"))
        go_to("Partages")
        keys("Right", "s")
        sees("Arrêter de partager")
        keys("Enter")
        sees(f"« {NAME} » n'est plus partagé")
        bob.fail(fetch(URL))
        t.assertEqual(shares(), [])

    with subtest("pendant une coupure, la fenêtre revient avec l'explication"):
        run("lockdown")
        go_to("web")
        paste("/home/owner/Mes photos")
        keys("Enter")
        sees("rien ne peut être ouvert", "/home/owner/Mes photos", timeout=60)
        keys("Escape")

    with subtest("en anglais, et dans une petite fenêtre"):
        run("lockdown --lift", user="root")
        quit()
        start_tui("en_US")
        sees("p share", "Shares")
        tmux("resize-window", "-x", "44", "-y", "16")
        time.sleep(1)
        paste("/home/owner/Mes photos")
        sees("Path", "With", "photos")
        capture("petite")
        # Sur Mes PC, qui n'a encore aucune machine ici, puis « bob ».
        keys("Enter")
        sees("Nobody could reach", timeout=60)
        keys("Right")
        sees("‹ bob ›")
        keys("Enter")
        sees("Shared", "http://", timeout=60)
        capture("petite, partagé")
        run("share stop")
        keys("Enter")
        quit()
  '';
}
