# La notification avant la fin d'une ouverture, et la prolongation, vérifiées avec un
# faux bureau sur le bus de session et du vrai trafic.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses keys;

  echo = import ./echo.nix;

  # Un serveur de notifications qui garde ce qui est affiché dans un fichier, et tout
  # ce qui l'a été dans un autre.
  desktop = ''
    import json, os

    import dbus, dbus.mainloop.glib, dbus.service
    from gi.repository import GLib

    NAME = "org.freedesktop.Notifications"

    class Desktop(dbus.service.Object):
        shown, history = {}, []

        def save(self):
            for name, content in [("shown", self.shown), ("history", self.history)]:
                with open(f"/tmp/{name}.tmp", "w") as file:
                    json.dump(content, file)
                os.rename(f"/tmp/{name}.tmp", f"/tmp/{name}")

        @dbus.service.method(NAME, "", "as")
        def GetCapabilities(self):
            return ["actions", "body", "body-markup"]

        @dbus.service.method(NAME, "", "ssss")
        def GetServerInformation(self):
            return "desktop", "loquet", "1", "1.2"

        @dbus.service.method(NAME, "susssasa{sv}i", "u")
        def Notify(self, app, replaces, icon, summary, body, actions, hints, timeout):
            self.history.append({"app": app, "summary": summary, "body": body, "actions": actions})
            self.shown[len(self.history)] = self.history[-1]
            self.save()
            return len(self.history)

        @dbus.service.method(NAME, "u", "")
        def CloseNotification(self, id):
            self.shown.pop(int(id), None)
            self.save()
            self.NotificationClosed(id, 3)

        @dbus.service.signal(NAME, "uu")
        def NotificationClosed(self, id, reason):
            pass

        @dbus.service.signal(NAME, "us")
        def ActionInvoked(self, id, action):
            pass

        # Ce que ferait la souris.
        @dbus.service.method("test.Mouse", "u", "")
        def Click(self, id):
            self.ActionInvoked(id, self.shown[int(id)]["actions"][0])

        @dbus.service.method("test.Mouse", "u", "")
        def Dismiss(self, id):
            del self.shown[int(id)]
            self.save()
            self.NotificationClosed(id, 2)

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    name = dbus.service.BusName(NAME, bus)
    server = Desktop(bus, "/org/freedesktop/Notifications")
    server.save()
    GLib.MainLoop().run()
  '';

  # Un agent polkit graphique : il note ce qu'on lui demande, puis donne le mot de passe
  # quand /tmp/password existe.
  agent = ''
    import os, subprocess

    import dbus, dbus.mainloop.glib, dbus.service, gi
    gi.require_version("Polkit", "1.0")
    gi.require_version("PolkitAgent", "1.0")
    from gi.repository import GLib, Polkit, PolkitAgent

    class Agent(dbus.service.Object):
        def answer(self):
            if not os.path.exists("/tmp/password"):
                return True
            self.session.response("secret")
            return False

        @dbus.service.method(
            "org.freedesktop.PolicyKit1.AuthenticationAgent",
            "sssa{ss}sa(sa{sv})",
            "",
            async_callbacks=("done", "failed"),
        )
        def BeginAuthentication(
            self, action, message, icon, details, cookie, identities, done, failed
        ):
            owner = Polkit.UnixUser.new_for_name("owner")
            self.session = PolkitAgent.Session.new(owner, cookie)
            self.session.connect("request", lambda *_: GLib.timeout_add(100, self.answer))
            self.session.connect("completed", lambda *_: done())
            self.session.initiate()
            with open("/tmp/asked", "w") as file:
                file.write(action)

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    agent = Agent(bus, "/test/agent")
    session = subprocess.check_output(
        ["loginctl", "show-user", "owner", "--property=Display", "--value"], text=True
    ).strip()
    authority = bus.get_object("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority")
    authority.RegisterAuthenticationAgent(
        ("unix-session", dbus.Dictionary({"session-id": session}, signature="sv")),
        "fr_FR.UTF-8",
        "/test/agent",
        dbus_interface="org.freedesktop.PolicyKit1.Authority",
    )
    open("/tmp/agent", "w").close()
    GLib.MainLoop().run()
  '';
in
{
  name = "loquet-notification";

  nodes = {
    inherit (network.nodes) server;

    bob = {
      imports = [
        network.nodes.bob
        echo
      ];
      networking.firewall.trustedInterfaces = [ "wg0" ];
    };

    pc =
      { pkgs, ... }:
      let
        python = pkgs.python3.withPackages (packages: [
          packages.dbus-python
          packages.pygobject3
        ]);
        script = name: text: "${python}/bin/python3 ${pkgs.writeText name text}";
      in
      {
        imports = [
          network.nodes.pc
          echo
        ];
        services.loquet.links.wg-friends = {
          addresses = [ addresses.pc ];
          # Une clé de test : un vrai secret n'irait pas dans le Nix store.
          privateKeyFile = "/etc/wg-friends.key";
          server = {
            publicKey = keys.server.public;
            inherit (wireguard) endpoint;
          };
        };
        environment.etc."wg-friends.key" = {
          text = keys.pc.private;
          mode = "0400";
        };

        # Le compte est connecté, d'abord sans bureau.
        users.users.owner = {
          linger = true;
          password = "secret";
          extraGroups = [ "wheel" ];
        };
        systemd.user = {
          targets.desktop = {
            bindsTo = [ "graphical-session.target" ];
            before = [ "graphical-session.target" ];
          };
          services.agent = {
            path = [ pkgs.systemd ];
            environment.GI_TYPELIB_PATH = lib.makeSearchPath "lib/girepository-1.0" [
              pkgs.polkit.out
              pkgs.glib.out
            ];
            serviceConfig.ExecStart = script "agent.py" agent;
          };
          services.desktop = {
            # Prêt après la session, comme certains bureaux.
            wantedBy = [ "graphical-session.target" ];
            after = [ "graphical-session.target" ];
            partOf = [ "graphical-session.target" ];
            serviceConfig = {
              Type = "dbus";
              ExecStartPre = "${pkgs.coreutils}/bin/sleep 8";
              BusName = "org.freedesktop.Notifications";
              ExecStart = script "desktop.py" desktop;
            };
          };
        };
      };
  };

  testScript = ''
    import json
    import time

    PC = "${addresses.pc}"
    TITLE = "Un accès va se fermer"

    def loquet(args, user="owner"):
        return f"su {user} -c 'LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="owner"):
        for args in commands:
            output = pc.succeed(loquet(args, user))
        return output

    def refused(args, explanation, code=1, user="owner"):
        status, output = pc.execute(loquet(args, user))
        t.assertEqual(status, code, output)
        t.assertIn(explanation, output)

    def openings(name="jeux"):
        groups = json.loads(run("status --json"))["groups"]
        return next(group for group in groups if group["name"] == name)["openings"]

    def seconds_left(name="jeux"):
        [opening] = openings(name)
        return opening["seconds_left"]

    def session(command):
        return f"systemctl --user --machine=owner@.host {command}"

    def shown():
        return json.loads(pc.succeed("cat /tmp/shown"))

    def history():
        return json.loads(pc.succeed("cat /tmp/history"))

    def mouse(action, id):
        pc.succeed(
            "su owner -c 'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus"
            " busctl --user call org.freedesktop.Notifications"
            f" /org/freedesktop/Notifications test.Mouse {action} u {id}'"
        )

    def wait_for_popup(timeout):
        pc.wait_until_succeeds("grep summary /tmp/shown", timeout=timeout)
        [(id, popup)] = shown().items()
        return id, popup

    def wait_for_no_popup():
        pc.wait_until_fails("grep summary /tmp/shown", timeout=10)

    def nothing_runs():
        pc.wait_until_fails("pgrep -x loquet || pgrep -x notify-send", timeout=10)

    def http(port):
        return f"curl -sf --noproxy '*' -m 3 http://{PC}:{port}/"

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

    start_all()
    for machine in [server, bob, pc]:
        machine.wait_for_unit("multi-user.target")
    pc.wait_for_unit("default.target", "owner")

    run(
        "group add jeux",
        "member add jeux bob",
        "device add bob portable ${addresses.bob}",
        "permission add jeux in tcp 8080",
        "permission add jeux in tcp 3600",
        user="root",
    )

    with subtest("sans session graphique, l'expiration fonctionne normalement"):
        run("open jeux --for 25s")
        bob.wait_until_succeeds(http(8080), timeout=20)
        pc.sleep(25)
        bob.fail(http(8080))
        t.assertEqual(openings(), [])

    with subtest("prolonger ajoute du temps sans couper la connexion en cours"):
        run("open jeux --member bob --for 40s")
        start_drip()
        run("extend jeux --member bob --for 10min")
        t.assertTrue(570 < seconds_left() <= 640)
        pc.sleep(42)
        t.assertTrue(drip_moves())
        run("extend jeux --member bob")
        t.assertTrue(2300 < seconds_left() <= 2400)

    with subtest("on ne prolonge que ce qui est en cours, exactement"):
        refused("extend jeux", "rien à prolonger")
        refused("extend jeux --member bob in tcp 8080", "rien à prolonger")
        refused("extend inconnu", "Aucun groupe « inconnu »")
        refused("extend jeux --until-reboot", "Argument inattendu : --until-reboot", code=2)
        run("close jeux")
        refused("extend jeux --member bob", "rien à prolonger")
        bob.fail(http(8080))
        run("open jeux --for 3s")
        pc.sleep(4)
        refused("extend jeux", "rien à prolonger")
        bob.fail(http(8080))
        run("open jeux --until-reboot")
        refused("extend jeux", "jusqu'au redémarrage")
        run("close jeux")

    with subtest("une ouverture d'avant la session est annoncée, avec sa cible et le temps restant"):
        run("open jeux --member bob in tcp 3600 --for 310s")
        start_drip()
        pc.sleep(12)
        pc.succeed(session("start desktop.target"))
        id, popup = wait_for_popup(30)
        t.assertEqual(popup["app"], "Loquet")
        t.assertEqual(popup["summary"], TITLE)
        t.assertEqual(popup["body"], "jeux: bob, Entrant TCP 3600, encore 5 min")
        t.assertEqual(popup["actions"], ["extend", "Prolonger de 30 min"])

    with subtest("le bouton prolonge, sans couper la connexion en cours"):
        mouse("Click", id)
        wait_for_no_popup()
        pc.wait_until_succeeds(loquet("status") + " | grep -E 'encore 3[45] min'", timeout=10)
        t.assertTrue(drip_moves())
        # Prolongée, elle n'est plus à annoncer, et rien ne tourne en attendant.
        nothing_runs()
        run("close jeux")
        t.assertFalse(drip_moves())

    with subtest("une ouverture de 5 minutes ou moins n'est pas annoncée"):
        before = len(history())
        run("open jeux --for 5min", "open jeux --member bob --for 1min")
        run("extend jeux --member bob --for 1min")
        pc.sleep(5)
        t.assertEqual(len(history()), before)
        run("close jeux")

    with subtest("fermer ou prolonger retire la notification, même depuis root"):
        run("open jeux --for 303s", user="root")
        wait_for_popup(15)
        run("close jeux")
        wait_for_no_popup()
        run("open jeux --for 303s", user="root")
        wait_for_popup(15)
        run("extend jeux --for 1h", user="root")
        wait_for_no_popup()
        nothing_runs()
        # Fermée avant, elle ne sera jamais annoncée.
        run("open jeux --for 305s", "close jeux")
        before = len(history())
        pc.sleep(10)
        t.assertEqual(len(history()), before)

    with subtest("un clic arrivé trop tard ne prolonge et ne rouvre rien"):
        for reopened in [False, True]:
            run("open jeux --for 303s")
            id, _ = wait_for_popup(15)
            pc.succeed("pkill -STOP -x loquet")
            run("close jeux")
            if reopened:
                run("open jeux --for 200s")
            mouse("Click", id)
            pc.succeed("pkill -CONT -x loquet")
            id, popup = wait_for_popup(10)
            t.assertEqual(popup["summary"], "Accès non prolongé")
            t.assertIn("rien à prolonger", popup["body"])
            t.assertEqual(popup["actions"], [])
            mouse("Dismiss", id)
            if reopened:
                t.assertLessEqual(seconds_left(), 200)
                run("close jeux")
            else:
                t.assertEqual(openings(), [])
                bob.fail(http(8080))

    with subtest("un nom ne peut pas mettre en forme la notification"):
        name = r"<b>a</b> & \n c"
        run(f'group add "{name}"', f'member add "{name}" bob', user="root")
        run(f'open "{name}" --for 303s')
        id, popup = wait_for_popup(15)
        t.assertIn(r"&lt;b&gt;a&lt;/b&gt; &amp; \n c: tous les membres", popup["body"])
        mouse("Dismiss", id)
        run(f'group remove "{name}"')

    with subtest("la fin d'un partage s'annonce et se prolonge de même"):
        # Un nom qui commence par un tiret n'est pas une option.
        pc.succeed("echo x > /home/owner/a.txt; echo x > /home/owner/--help")
        run("share /home/owner/--help --with bob --for 303s")
        id, popup = wait_for_popup(20)
        t.assertEqual(popup["body"], "--help: bob, encore 5 min")
        run("share stop")
        wait_for_no_popup()
        run("share /home/owner/a.txt --with bob --for 304s")
        id, popup = wait_for_popup(20)
        t.assertEqual(popup["body"], "a.txt: bob, encore 5 min")
        mouse("Click", id)
        wait_for_no_popup()
        pc.wait_until_succeeds(loquet("share list") + " | grep -E 'encore 3[45] min'", timeout=10)
        bob.succeed(http(8000) + "a.txt")
        run("share stop")
        bob.fail(http(8000) + "a.txt")
        nothing_runs()

    with subtest("deux ouvertures sont annoncées chacune, une seule fois"):
        before = len(history())
        run("open jeux --for 304s", "open jeux --member bob --for 308s")
        pc.wait_until_succeeds("grep -E 'summary.*summary' /tmp/shown", timeout=20)
        ids = list(shown())
        mouse("Dismiss", ids[0])
        # Un autre changement ne réveille pas celle qui a été ignorée.
        run("open jeux in tcp 8080 --for 10s")
        pc.sleep(3)
        t.assertEqual(list(shown()), ids[1:])
        t.assertEqual(len(history()), before + 2)
        run("close jeux")
        wait_for_no_popup()
        nothing_runs()

    with subtest("l'annonce arrive à temps même si l'heure est réglée ou loquetd arrêté"):
        before = len(history())
        start = time.monotonic()
        run("open jeux --for 400s")
        nothing_runs()
        pc.succeed("date -s '1 hour'")
        pc.sleep(5)
        nothing_runs()
        pc.succeed("date -s '1 hour ago'")
        pc.sleep(5)
        nothing_runs()
        t.assertEqual(len(history()), before)
        pc.succeed("systemctl stop loquetd.service")
        id, popup = wait_for_popup(120)
        t.assertTrue(95 < time.monotonic() - start < 115)
        t.assertEqual(popup["body"], "jeux: tous les membres, encore 5 min")

    with subtest("ignorer la notification laisse l'accès expirer"):
        start_drip()
        bob.succeed(http(8080))
        pc.sleep(290)
        wait_for_popup(1)
        pc.sleep(13)
        t.assertFalse(drip_moves())
        bob.fail(http(8080))
        wait_for_no_popup()
        nothing_runs()
        t.assertEqual(len(history()), before + 1)

    run("service add Flux tcp 3600", "service mark Flux")

    with subtest("sans personne pour donner le mot de passe, un accès sensible n'est pas prolongé"):
        run("open jeux in tcp 3600 --for 303s", user="root")
        start_drip()
        id, popup = wait_for_popup(15)
        t.assertEqual(popup["body"], "jeux: tous les membres, Entrant TCP 3600, encore 5 min")
        refused("extend jeux in tcp 3600", "Mot de passe non donné")
        mouse("Click", id)
        pc.wait_until_succeeds("grep 'Mot de passe non donn' /tmp/shown", timeout=15)
        [(id, popup)] = shown().items()
        t.assertEqual(popup["summary"], "Accès non prolongé")
        t.assertLessEqual(seconds_left(), 300)
        t.assertTrue(drip_moves())
        mouse("Dismiss", id)
        run("close jeux")
        # Le reste se prolonge sans mot de passe.
        run("open jeux in tcp 8080", "extend jeux in tcp 8080", "close jeux")

    with subtest("le bouton demande le mot de passe d'un accès sensible, puis prolonge"):
        pc.wait_until_tty_matches("1", "login: ")
        pc.send_chars("owner\n")
        pc.wait_until_tty_matches("1", "Password: ")
        pc.send_chars("secret\n")
        pc.wait_until_succeeds("pgrep -u owner bash")
        pc.succeed(session("start agent"))
        pc.wait_for_file("/tmp/agent", timeout=30)

        run("open jeux in tcp 3600 --for 303s", user="root")
        start_drip()
        id, _ = wait_for_popup(15)
        mouse("Click", id)
        pc.wait_until_succeeds("grep open-sensitive /tmp/asked", timeout=15)
        t.assertLessEqual(seconds_left(), 300)
        pc.succeed("touch /tmp/password")
        pc.wait_until_succeeds(loquet("status") + " | grep -E 'encore 3[45] min'", timeout=15)
        t.assertTrue(drip_moves())
        run("close jeux")
        t.assertFalse(drip_moves())

    with subtest("le mot de passe ne vaut que pour l'ouverture d'alors"):
        for reopened in [False, True]:
            pc.succeed("rm -f /tmp/password /tmp/asked /tmp/output")
            run("open jeux in tcp 3600 --for 1h", user="root")
            # Depuis la session, pour que l'agent soit trouvé.
            pc.succeed(
                "systemd-run --user --machine=owner@.host --collect --setenv=LANG=fr_FR.UTF-8"
                " --property=StandardError=file:/tmp/output"
                " /run/current-system/sw/bin/loquet extend jeux in tcp 3600"
            )
            pc.wait_until_succeeds("grep open-sensitive /tmp/asked", timeout=15)
            run("close jeux")
            if reopened:
                run("open jeux in tcp 3600 --for 10min", user="root")
            pc.succeed("touch /tmp/password")
            pc.wait_until_succeeds("grep 'pas en cours' /tmp/output", timeout=15)
            if reopened:
                t.assertLessEqual(seconds_left(), 600)
                run("close jeux")
            else:
                t.assertEqual(openings(), [])

    with subtest("la coupure d'urgence retire la notification, et rien ne se prolonge pendant"):
        pc.succeed("rm -f /tmp/password /tmp/asked")
        run("open jeux in tcp 3600 --for 303s", user="root")
        wait_for_popup(15)
        run("lockdown")
        wait_for_no_popup()
        nothing_runs()
        refused("extend jeux in tcp 3600", "Coupure d'urgence en cours")
        run("lockdown --lift", user="root")

        # Un clic arrivé juste après la coupure.
        run("open jeux in tcp 3600 --for 303s", user="root")
        id, _ = wait_for_popup(15)
        pc.succeed("pkill -STOP -x loquet")
        run("lockdown")
        mouse("Click", id)
        pc.succeed("pkill -CONT -x loquet")
        id, popup = wait_for_popup(10)
        t.assertEqual(popup["summary"], "Accès non prolongé")
        t.assertIn("Coupure d'urgence en cours", popup["body"])
        mouse("Dismiss", id)
        # Le mot de passe n'a jamais été demandé.
        pc.fail("test -e /tmp/asked")
        run("lockdown --lift", user="root")
        t.assertEqual(openings(), [])

    with subtest("un accès sensible dure 8 h au maximum, prolongations comprises"):
        run("open jeux --for 1h", "extend jeux --for 3h", "extend jeux --for 4h", user="root")
        refused("extend jeux --for 1s", "8 h au maximum", user="root")
        t.assertTrue(8 * 3600 - 60 < seconds_left() <= 8 * 3600)
        run("close jeux")
        # Devenu sensible après coup, il garde la limite depuis son début.
        run("service add Autre tcp 8080", "open jeux in tcp 8080 --for 7h", "extend jeux in tcp 8080 --for 2h")
        run("service mark Autre")
        refused("extend jeux in tcp 8080 --for 1s", "8 h au maximum", user="root")
        run("close jeux", "service remove Autre", user="root")

    with subtest("une ouverture d'avant une mise à jour reste limitée et prolongeable"):
        run("open jeux --for 1h", user="root")
        file = "/run/loquetd/openings.json"
        old = json.loads(pc.succeed(f"cat {file}"))
        del old["last_id"]
        for opening in old["current"]:
            for field in ["id", "since", "given"]:
                del opening[field]
        pc.succeed("systemctl stop loquetd.service", f"echo '{json.dumps(old)}' > {file}")
        refused("extend jeux --for 7h", "8 h au maximum", user="root")
        run("extend jeux", user="root")
        t.assertTrue(5300 < seconds_left() <= 5400)
        run("close jeux")

    with subtest("la session fermée, l'expiration fonctionne encore"):
        pc.succeed(session("stop graphical-session.target desktop.target"))
        run("open jeux in tcp 8080 --for 20s")
        bob.succeed(http(8080))
        pc.sleep(20)
        bob.fail(http(8080))
  '';
}
