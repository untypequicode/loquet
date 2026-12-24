# L'icône de la barre du bureau : ce qu'elle montre, et ce que fait son menu, vérifiés
# avec une fausse barre sur le bus de session et du vrai trafic.
{ lib, loquetModule }:

let
  common = import ./tui-common.nix { inherit lib loquetModule; };

  prelude = ''
    import json, os

    import dbus, dbus.mainloop.glib, dbus.service
    from gi.repository import GLib

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()

    def save(name, content):
        with open(f"/tmp/{name}.tmp", "w") as file:
            json.dump(content, file)
        os.rename(f"/tmp/{name}.tmp", f"/tmp/{name}")
  '';

  # Une barre qui, comme les vraies, ne relit une icône que si on la prévient.
  bar = prelude + ''
    NAME = "org.kde.StatusNotifierWatcher"
    ITEM = "org.kde.StatusNotifierItem"
    MENU = "com.canonical.dbusmenu"

    class Bar(dbus.service.Object):
        items, signals = {}, []

        @dbus.service.method(NAME, "s", "")
        def RegisterStatusNotifierItem(self, service):
            self.items[service] = None
            GLib.idle_add(self.read)

        @dbus.service.method(dbus.PROPERTIES_IFACE, "ss", "v")
        def Get(self, interface, name):
            return True

        def read(self):
            for service in self.items:
                item = bus.get_object(service, "/StatusNotifierItem")
                self.items[service] = item.GetAll(ITEM, dbus_interface=dbus.PROPERTIES_IFACE)
            shown = [
                {name: value for name, value in item.items() if name != "IconPixmap"}
                | {"sizes": [[w, h, len(data), sum(data[::4])] for w, h, data in item["IconPixmap"]]}
                for item in self.items.values()
            ]
            save("items", shown)

        def signal(self, *arguments, member):
            self.signals.append(member)
            save("signals", self.signals)
            if member != "LayoutUpdated":
                self.read()

        def left(self, name, old, new):
            if not new and self.items.pop(name, None):
                self.read()

        def menu(self):
            [(service, item)] = self.items.items()
            return dbus.Interface(bus.get_object(service, item["Menu"]), MENU)

        # Ce que ferait la souris.
        @dbus.service.method("test.Mouse", "", "s")
        def Open(self):
            def entry(id, properties, children):
                return dict(properties) | {"id": id, "children": [entry(*child) for child in children]}
            updated = self.menu().AboutToShow(0)
            _, layout = self.menu().GetLayout(0, -1, dbus.Array([], "s"))
            return json.dumps({"updated": updated} | entry(*layout))

        @dbus.service.method("test.Mouse", "i", "")
        def Click(self, id):
            self.menu().Event(id, "clicked", dbus.Int32(0), 0)

        # Comme les barres qui lisent un niveau à la fois et groupent leurs demandes.
        @dbus.service.method("test.Mouse", "ii", "s")
        def ClickInGroup(self, parent, id):
            self.menu().AboutToShowGroup([parent])
            _, (_, _, children) = self.menu().GetLayout(parent, 1, dbus.Array([], "s"))
            nested = [len(child[2]) for child in children]
            properties = self.menu().GetGroupProperties([id], dbus.Array([], "s"))
            self.menu().EventGroup([(id, name, dbus.Int32(0), dbus.UInt32(0)) for name in ("opened", "clicked")])
            return json.dumps([nested, properties])

    name = dbus.service.BusName(NAME, bus)
    bar = Bar(bus, "/StatusNotifierWatcher")
    save("items", [])
    bus.add_signal_receiver(bar.signal, dbus_interface=ITEM, member_keyword="member")
    bus.add_signal_receiver(bar.signal, dbus_interface=MENU, member_keyword="member")
    bus.add_signal_receiver(bar.left, "NameOwnerChanged", dbus.BUS_DAEMON_IFACE)
    GLib.MainLoop().run()
  '';

  notifications = prelude + ''
    NAME = "org.freedesktop.Notifications"

    class Notifications(dbus.service.Object):
        history = []

        @dbus.service.method(NAME, "", "as")
        def GetCapabilities(self):
            return ["body", "body-markup"]

        @dbus.service.method(NAME, "", "ssss")
        def GetServerInformation(self):
            return "desktop", "loquet", "1", "1.2"

        @dbus.service.method(NAME, "susssasa{sv}i", "u")
        def Notify(self, app, replaces, icon, summary, body, actions, hints, timeout):
            self.history.append([summary, body])
            save("notifications", self.history)
            return len(self.history)

    name = dbus.service.BusName(NAME, bus)
    notifications = Notifications(bus, "/org/freedesktop/Notifications")
    save("notifications", [])
    GLib.MainLoop().run()
  '';
in
{
  name = "loquet-tray";

  nodes = {
    inherit (common.nodes) server bob;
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
        imports = [ common.nodes.pc ];
        services.loquet = {
          tray.enable = true;
          links.wg-friends.fullTunnel.allow = true;
        };

        # Le terminal du bureau : une fenêtre de tmux.
        environment.systemPackages = [
          (pkgs.makeDesktopItem {
            name = "tmux-window";
            desktopName = "tmux";
            exec = "tmux -u new-window";
            categories = [ "TerminalEmulator" ];
            extraConfig.X-TerminalArgExec = "";
          })
        ];
        environment.pathsToLink = [ "/share/applications" ];
        # La place d'alice sur le même serveur, à importer.
        environment.etc."autre.conf".text = ''
          [Interface]
          PrivateKey = ${common.wireguard.keys.alice.private}
          Address = ${common.wireguard.addresses.alice}/24
          [Peer]
          PublicKey = ${common.wireguard.keys.server.public}
          Endpoint = ${common.wireguard.endpoint}
          AllowedIPs = 0.0.0.0/0
        '';

        users.users.owner.linger = true;
        systemd.user = {
          targets.desktop = {
            bindsTo = [ "graphical-session.target" ];
            before = [ "graphical-session.target" ];
          };
          services.bar.serviceConfig = {
            Type = "dbus";
            BusName = "org.kde.StatusNotifierWatcher";
            ExecStart = script "bar.py" bar;
          };
          services.notifications.serviceConfig = {
            Type = "dbus";
            BusName = "org.freedesktop.Notifications";
            ExecStart = script "notifications.py" notifications;
          };
        };
      };
  };

  testScript = common.helpers + ''
    REFUSED = "Loquet n'a pas fait ce changement"

    def session(command):
        return f"systemctl --user --machine=owner@.host {command}"

    def mouse(action, *arguments):
        output = pc.succeed(
            "su owner -c 'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus"
            " busctl --user --json=short call org.kde.StatusNotifierWatcher"
            f" /StatusNotifierWatcher test.Mouse {action} {' '.join(map(str, arguments))}'"
        )
        return json.loads(output)["data"] if output.strip() else None

    def read(name):
        return json.loads(pc.succeed(f"cat /tmp/{name}"))

    def shows(icon, timeout=10):
        """L'icône que la barre affiche, sans qu'on lui demande de la relire."""
        pc.wait_until_succeeds(f"grep '\"IconName\": \"loquet-{icon}\"' /tmp/items", timeout=timeout)
        [item] = read("items")
        # Le fichier SVG existe, et les images de secours ne sont pas vides.
        pc.succeed(f"test -s {item['IconThemePath']}/hicolor/scalable/apps/loquet-{icon}.svg")
        t.assertEqual([size[:3] for size in item["sizes"]], [[n, n, n * n * 4] for n in (16, 32, 48)])
        t.assertTrue(all(opaque > 0 for *_, opaque in item["sizes"]))
        return item

    def menu():
        return json.loads(mouse("Open")[0])

    def labels(entries):
        return [entry["label"] for entry in entries["children"] if "label" in entry]

    def find(entries, start):
        for entry in entries["children"]:
            if entry.get("label", "").startswith(start):
                return entry
            if found := find(entry, start):
                return found
        return None

    def click(start):
        entry = find(menu(), start)
        assert entry, f"{start} absent de {menu()}"
        mouse("Click", "i", entry["id"])

    def notified(title, text):
        pc.wait_until_succeeds("test -s /tmp/notifications && grep -F '\"' /tmp/notifications", timeout=15)
        [*_, (shown_title, body)] = read("notifications")
        t.assertEqual(shown_title, title)
        t.assertIn(text, body)
        pc.succeed(session("restart notifications"))

    def openings(name="jeux"):
        [group] = [group for group in status()["groups"] if group["name"] == name]
        return group["openings"]

    def loquetd_stops():
        pc.wait_until_succeeds(
            'test "$(systemctl show -P ActiveState loquetd.service)" = inactive', timeout=90
        )

    def tray_pid():
        return pc.succeed(session("show -P MainPID loquet-tray")).strip()

    def activity(pid):
        """Les réveils et le temps de processeur depuis le lancement."""
        switches = pc.succeed(f"grep ctxt_switches /proc/{pid}/status")
        runtime = pc.succeed(f"grep sum_exec_runtime /proc/{pid}/sched")
        return switches, runtime

    run(
        "group add jeux",
        "member add jeux bob",
        "device add bob portable ${common.wireguard.addresses.bob}",
        "permission add jeux in tcp 8080",
        "group add admin",
        "member add admin bob",
        "permission add admin in tcp 3600",
        "service add Flux tcp 3600",
        "service mark Flux",
        user="root",
    )

    with subtest("sans barre, l'icône attend sans bruit"):
        pc.wait_for_unit("default.target", "owner")
        pc.succeed(session("start notifications desktop.target"))
        pc.wait_until_succeeds("pgrep -x loquet", timeout=20)
        pid = tray_pid()
        pc.sleep(5)
        t.assertEqual(tray_pid(), pid)
        t.assertEqual(pc.succeed("journalctl -b _COMM=loquet -o cat"), "")

    with subtest("la barre arrive : rien n'est ouvert"):
        pc.succeed(session("start bar"))
        item = shows("closed")
        t.assertEqual(item["Id"], "loquet")
        t.assertEqual(item["Status"], "Active")
        t.assertTrue(item["ItemIsMenu"])
        t.assertEqual(item["ToolTip"][2:], ["Aucun accès ouvert", "Permanent : web"])
        shown = menu()
        t.assertEqual(
            labels(shown),
            [
                "Aucun accès ouvert",
                "Permanent : web",
                "Ouvrir pour 2 h",
                "Tout couper",
                "Tunnel complet : éteint",
                "Ouvrir Loquet",
            ],
        )
        t.assertFalse(shown["children"][0]["enabled"])
        t.assertEqual(labels(find(shown, "Ouvrir pour")), ["admin (accès sensible : Flux)", "jeux"])

    with subtest("ouvrir un groupe pour 2 h, puis le fermer"):
        bob.fail(http(8080))
        click("jeux")
        item = shows("open")
        bob.succeed(http(8080))
        [opening] = openings()
        t.assertTrue(7100 < opening["seconds_left"] <= 7200)
        t.assertRegex(
            "|".join(item["ToolTip"][2:]),
            r"^1 accès ouvert\|jeux: tous les membres, jusqu'(à|au .*) \d\d:\d\d\nPermanent : web$",
        )
        shown = menu()
        t.assertRegex(labels(shown)[2], r"^Fermer jeux \(tous les membres, encore (2 h|1 h 59 min)\)$")
        t.assertEqual(labels(find(shown, "Ouvrir pour")), ["admin (accès sensible : Flux)"])
        closing = find(shown, "Fermer jeux")["id"]
        nested, [[id, properties]] = json.loads(mouse("ClickInGroup", "ii", 0, closing)[0])
        t.assertEqual(set(nested), {0})
        t.assertEqual((id, properties["label"]), (closing, find(shown, "Fermer jeux")["label"]))
        shows("closed")
        bob.fail(http(8080))
        t.assertEqual(openings(), [])

    with subtest("un clic sur un menu dépassé ne vise pas autre chose"):
        run("open jeux --member bob --for 1h")
        shows("open")
        mouse("Click", "i", closing + 100)
        mouse("Click", "i", find(menu(), "Tout couper")["id"])
        pc.sleep(2)
        t.assertEqual(len(openings()), 1)
        t.assertFalse(status()["lockdown"])
        run("close jeux")
        shows("closed")

    with subtest("une ouverture faite ailleurs apparaît, compte et disparaît, loquetd arrêté"):
        run("open jeux --member bob in tcp 8080 --for 130s")
        shows("open")
        t.assertIn("Fermer jeux (bob, Entrant TCP 8080, encore 3 min)", labels(menu()))
        t.assertIn("bob, Entrant TCP 8080, jusqu'", read("items")[0]["ToolTip"][3])
        loquetd_stops()
        pc.sleep(15)
        shown = menu()
        t.assertTrue(shown["updated"])
        t.assertRegex(labels(shown)[2], "encore [12] min")
        # Ouvrir le menu ne réveille pas loquetd.
        pc.fail("systemctl is-active loquetd.service")
        shows("closed", timeout=130)
        t.assertEqual(openings(), [])

    with subtest("un partage apparaît, et s'arrête depuis le menu"):
        pc.succeed("echo x > /home/owner/a.txt")
        run("share /home/owner/a.txt --with bob")
        item = shows("open")
        t.assertEqual(item["ToolTip"][2], "1 accès ouvert")
        t.assertIn("a.txt: bob, jusqu", item["ToolTip"][3])
        bob.succeed(http(8000) + "a.txt")
        label = find(menu(), "Arrêter le partage")["label"]
        t.assertRegex(label, r"^Arrêter le partage : a.txt \(bob, encore (2 h|1 h 59 min)\)$")
        click("Arrêter le partage")
        shows("closed")
        bob.fail(http(8000) + "a.txt")
        t.assertNotIn("shares", status())

    with subtest("un accès sensible sans personne pour donner le mot de passe est refusé"):
        click("admin")
        notified(REFUSED, "Mot de passe non donné")
        t.assertEqual(openings("admin"), [])
        shows("closed")

    log_in()
    # Ce que fait une session graphique au démarrage.
    tmux("send-keys", "systemctl --user import-environment PATH XDG_DATA_DIRS TMUX", "Enter")
    pc.succeed(session("start agent"))
    pc.wait_for_file("/tmp/agent", timeout=30)

    with subtest("la fenêtre du bureau demande le mot de passe d'un accès sensible"):
        click("admin")
        pc.wait_until_succeeds("grep open-sensitive /tmp/asked", timeout=15)
        t.assertEqual(openings("admin"), [])
        # Pendant la question, le reste marche.
        click("jeux")
        shows("open")
        click("Fermer jeux")
        shows("closed")
        pc.succeed("touch /tmp/password")
        shows("open")
        t.assertTrue(openings("admin")[0]["seconds_left"] > 7000)
        t.assertEqual(read("notifications"), [])
        pc.succeed("rm /tmp/password /tmp/asked")

    with subtest("tout couper se confirme, et lever la coupure demande le mot de passe"):
        bob.succeed(http(80))
        shown = menu()
        [confirm] = find(shown, "Tout couper")["children"]
        t.assertEqual(find(shown, "Tout couper")["children-display"], "submenu")
        mouse("Click", "i", confirm["id"])
        item = shows("lockdown")
        t.assertEqual(item["ToolTip"][2], "Coupure d'urgence en cours")
        bob.fail(http(80))
        bob.fail(http(3600))
        t.assertTrue(status()["lockdown"])
        t.assertEqual(
            labels(menu()),
            ["Coupure d'urgence en cours", "Lever la coupure", "Tunnel complet : éteint", "Ouvrir Loquet"],
        )
        click("Lever la coupure")
        pc.wait_until_succeeds("grep lift-lockdown /tmp/asked", timeout=15)
        t.assertTrue(status()["lockdown"])
        pc.succeed("touch /tmp/password")
        shows("closed")
        bob.wait_until_succeeds(http(80), timeout=20)
        pc.succeed("rm /tmp/password /tmp/asked")

    with subtest("le menu ouvre l'interface dans le terminal, qui survit à l'icône"):
        click("Ouvrir Loquet")
        sees("GROUPES", "! coupure d'urgence", timeout=30)
        pc.succeed(session("restart loquet-tray"))
        shows("closed")
        sees("GROUPES")

    with subtest("l'interface choisit aussi le tunnel complet"):
        keys("v")
        sees("Tunnel complet", "wg-friends", "éteint")
        keys("Enter")
        sees("⇄ wg-friends · actif", "Tunnel complet « wg-friends » actif")
        t.assertEqual(status()["full_tunnel"]["state"], "active")
        capture("tunnel")
        keys("v")
        sees("Arrêter le tunnel complet")
        keys("Enter")
        sees("Tunnel complet arrêté")
        sees_no("⇄ wg-friends")
        t.assertNotIn("full_tunnel", status())
        keys("q")

    with subtest("le menu met et arrête le tunnel complet, et la barre le montre"):
        t.assertEqual(shows("closed")["OverlayIconName"], "")
        click("Tout Internet par wg-friends")
        pc.wait_until_succeeds("grep '\"OverlayIconName\": \"loquet-tunnel\"' /tmp/items", timeout=15)
        # Le cadenas ne parle que des accès.
        item = shows("closed")
        pc.succeed(f"test -s {item['IconThemePath']}/hicolor/scalable/apps/loquet-tunnel.svg")
        pc.wait_until_succeeds("grep 'Tunnel complet : wg-friends (actif)' /tmp/items", timeout=15)
        t.assertIn("Tunnel complet : wg-friends (actif)", labels(menu()))
        bob.succeed(http(80))
        server.succeed("ip link set wg0 down")
        pc.wait_until_succeeds("grep '\"OverlayIconName\": \"loquet-tunnel-down\"' /tmp/items", timeout=90)
        t.assertIn("Tunnel complet : wg-friends (tombé, Internet bloqué)", labels(menu()))
        server.succeed("ip link set wg0 up")
        pc.wait_until_succeeds("grep 'wg-friends (actif)' /tmp/items", timeout=90)
        click("Arrêter")
        pc.wait_until_succeeds("grep '\"OverlayIconName\": \"\"' /tmp/items", timeout=15)
        t.assertNotIn("full_tunnel", status())
        # L'éteindre lui a fait perdre ses routes.
        for address in [PC, BOB]:
            server.succeed(f"ip route replace {address} dev wg0")

    with subtest("un lien importé demande le mot de passe la première fois, ici comme dans l'interface"):
        run("import /etc/autre.conf")
        click("Tout Internet par lq-autre")
        pc.wait_until_succeeds("grep full-tunnel /tmp/asked", timeout=15)
        t.assertNotIn("full_tunnel", status())
        pc.succeed("touch /tmp/password")
        pc.wait_until_succeeds("grep 'lq-autre (actif)' /tmp/items", timeout=30)
        click("Arrêter")
        pc.wait_until_succeeds("grep '\"OverlayIconName\": \"\"' /tmp/items", timeout=15)
        pc.succeed("rm /tmp/password /tmp/asked")
        click("Tout Internet par lq-autre")
        pc.wait_until_succeeds("grep 'lq-autre (actif)' /tmp/items", timeout=30)
        pc.fail("test -e /tmp/asked")
        run("vpn off", "link remove lq-autre", "import /etc/autre.conf")
        click("Ouvrir Loquet")
        sees("GROUPES")
        keys("v")
        sees("lq-autre")
        keys("Enter")
        pc.wait_until_succeeds("grep full-tunnel /tmp/asked", timeout=15)
        sees("Ton mot de passe est demandé dans une autre fenêtre")
        t.assertNotIn("full_tunnel", status())
        pc.succeed("touch /tmp/password")
        sees("⇄ lq-autre · actif")
        keys("q")
        run("vpn off", "link remove lq-autre")
        pc.succeed("rm /tmp/password /tmp/asked")
        bob.wait_until_succeeds(http(80), timeout=60)

    with subtest("Loquet injoignable se voit, son retour aussi"):
        pc.succeed("systemctl stop loquetd.socket loquetd.service")
        item = shows("unreachable")
        t.assertIn("services.loquet.enable", item["ToolTip"][3])
        t.assertEqual(labels(menu()), ["Loquet ne répond pas", "Réessayer"])
        click("Réessayer")
        notified("Loquet ne répond pas", "services.loquet.enable")
        pc.succeed("systemctl start loquetd.socket")
        shows("closed")

    with subtest("l'icône revient quand la barre redémarre"):
        pc.succeed(session("stop bar"), "rm /tmp/items")
        run("open jeux")
        pc.sleep(3)
        pc.succeed(session("start bar"))
        shows("open")
        click("Fermer jeux")
        shows("closed")

    with subtest("un nom ne peut ni souligner une lettre, ni mettre en forme"):
        name = "a_b <b>{details}</b>"
        run(f'group add "{name}"', f'member add "{name}" bob', user="root")
        run(f'open "{name}"')
        shows("open")
        t.assertTrue(find(menu(), "Fermer a__b <b>{details}</b> (tous les membres, encore "))
        t.assertIn("a_b &lt;b&gt;{details}&lt;/b&gt;: tous", read("items")[0]["ToolTip"][3])
        click("Fermer a__b")
        shows("closed")
        run(f'group remove "{name}"')

    with subtest("elle existe en anglais"):
        pc.succeed(session("set-environment LANG=en_US.UTF-8"), session("restart loquet-tray"))
        pc.wait_until_succeeds("grep 'No open access' /tmp/items", timeout=10)
        t.assertEqual(
            labels(menu()),
            [
                "No open access",
                "Permanent: web",
                "Open for 2 h",
                "Cut everything",
                "Full tunnel: off",
                "Open Loquet",
            ],
        )

    with subtest("au repos, rien ne tourne, même avec une ouverture"):
        run("open jeux")
        shows("open")
        loquetd_stops()
        pid = tray_pid()
        before = activity(pid)
        pc.sleep(120)
        t.assertEqual(activity(pid), before)
        pc.fail("systemctl is-active loquetd.service")
        print("REPOS", *before, pc.succeed(f"grep -E 'Rss|Pss:|Private' /proc/{pid}/smaps_rollup"))
        run("close jeux")

    with subtest("la session fermée, l'icône s'arrête proprement"):
        pc.succeed(session("stop graphical-session.target desktop.target"))
        pc.wait_until_succeeds("grep -x '\\[\\]' /tmp/items", timeout=10)
        t.assertEqual(
            pc.succeed(session("show -P ActiveState -P Result loquet-tray")).split(),
            ["inactive", "success"],
        )
  '';
}
