# Ce que partagent les tests de l'interface : les machines, un agent polkit graphique,
# et de quoi taper dans tmux et lire l'écran.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses keys;

  echo = import ./echo.nix;

  # Un agent polkit graphique : il note ce qu'on lui demande, puis donne le mot de passe
  # quand /tmp/password existe.
  agent = ''
    import os, subprocess

    import dbus, dbus.mainloop.glib, dbus.service, gi
    gi.require_version("Polkit", "1.0")
    gi.require_version("PolkitAgent", "1.0")
    from gi.repository import GLib, Polkit, PolkitAgent

    INTERFACE = "org.freedesktop.PolicyKit1.AuthenticationAgent"

    class Agent(dbus.service.Object):
        def answer(self):
            if self.session and os.path.exists("/tmp/password"):
                self.session.response("secret")
                return False
            return self.session is not None

        @dbus.service.method(INTERFACE, "sssa{ss}sa(sa{sv})", "", async_callbacks=("done", "failed"))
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

        @dbus.service.method(INTERFACE, "s", "")
        def CancelAuthentication(self, cookie):
            self.session.cancel()
            self.session = None
            open("/tmp/cancelled", "w").close()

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
  inherit wireguard;
  inherit (network) serverAddress;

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
      {
        imports = [
          network.nodes.pc
          echo
        ];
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
          groups.web = {
            link = "wg-friends";
            members.bob.devices.laptop.addresses = [ addresses.bob ];
            incoming.tcp = [ 80 ];
          };
        };
        environment.etc."wg-friends.key" = {
          text = keys.pc.private;
          mode = "0400";
        };
        environment.systemPackages = [ pkgs.tmux ];
        # Sans compte : la dernière liste connue de Mes PC est écrite par le test.
        services.tailscale.enable = true;

        users.users.owner = {
          password = "secret";
          extraGroups = [ "wheel" ];
        };
        systemd.user.services.agent = {
          path = [ pkgs.systemd ];
          environment.GI_TYPELIB_PATH = lib.makeSearchPath "lib/girepository-1.0" [
            pkgs.polkit.out
            pkgs.glib.out
          ];
          serviceConfig.ExecStart =
            let
              python = pkgs.python3.withPackages (packages: [
                packages.dbus-python
                packages.pygobject3
              ]);
            in
            "${python}/bin/python3 ${pkgs.writeText "agent.py" agent}";
        };
      };
  };

  # Le début du script de test.
  helpers = ''
    import json
    import shlex
    import time

    PC, BOB = "${addresses.pc}", "${addresses.bob}"

    def loquet(args, user="owner"):
        return f"su {user} -c 'LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def run(*commands, user="owner"):
        for args in commands:
            output = pc.succeed(loquet(args, user))
        return output

    def status():
        return json.loads(run("status --json"))

    def http(port):
        return f"curl -sf --noproxy '*' -m 3 http://{PC}:{port}/"

    def tmux(*args):
        return pc.succeed("runuser -u owner -- tmux -u " + shlex.join(args))

    def screen():
        # Les espaces insécables gardent la ponctuation avec son mot.
        return tmux("capture-pane", "-p").replace(" ", " ")

    def wait_for(condition, timeout=20):
        end = time.monotonic() + timeout
        while not condition(screen()):
            if time.monotonic() > end:
                raise AssertionError("écran inattendu :\n" + screen())
            time.sleep(0.3)

    def sees(*texts, timeout=20):
        # Un long message continue sur la ligne suivante.
        wait_for(
            lambda shown: all(text in shown or text in " ".join(shown.split()) for text in texts),
            timeout,
        )

    def sees_no(text, timeout=20):
        wait_for(lambda shown: text not in shown, timeout)

    def keys(*names):
        for name in names:
            tmux("send-keys", name)
            time.sleep(0.2)

    def asks_password():
        # À la fin seulement : les questions précédentes sont encore à l'écran.
        wait_for(lambda shown: shown.rstrip().endswith(("Password:", "Mot de passe :")))

    def capture(title):
        print(f"ÉCRAN {title}\n{screen()}")

    def start_tui(lang="fr_FR"):
        """Lancée depuis un shell, pour voir dans quel état elle rend le terminal."""
        keys("C-l")
        tmux("send-keys", f"stty -g > /tmp/before; LANG={lang}.UTF-8 loquet; echo code=$?", "Enter")
        sees("! ")
        t.assertEqual(terminal("alternate_on"), "1")

    def terminal(variable):
        return tmux("display-message", "-p", "#{" + variable + "}").strip()

    def is_restored():
        """Le shell répond, et le terminal est exactement comme avant."""
        sees("code=")
        t.assertEqual(terminal("alternate_on"), "0")
        t.assertEqual(terminal("cursor_flag"), "1")
        keys("C-l")
        tmux("send-keys", "stty -g > /tmp/after; echo fini", "Enter")
        sees("\nfini")
        t.assertEqual(pc.succeed("cat /tmp/before"), pc.succeed("cat /tmp/after"))
        # Le serveur d'un partage lui survit.
        pc.fail("pgrep -ax loquet | grep -v share-server")

    def quit():
        keys("q")
        is_restored()

    def go_to(group):
        """Choisit ce groupe dans la liste."""
        keys("Escape", "Left", *["Up"] * 6)
        for _ in range(6):
            if any(line.startswith(" ▸") and f" {group} " in line for line in screen().splitlines()):
                return
            keys("Down")
        raise AssertionError(f"{group} introuvable :\n" + screen())

    def log_in():
        """Une vraie session, sans quoi polkit ne trouve aucun agent, et tmux dedans."""
        pc.wait_until_tty_matches("1", "login: ")
        pc.send_chars("owner\n")
        pc.wait_until_tty_matches("1", "Password: ")
        pc.send_chars("secret\n")
        pc.wait_until_succeeds("pgrep -u owner -t tty1 bash")
        pc.send_chars("tmux -u new-session -d -x 100 -y 30 'bash --norc'\n")
        pc.wait_until_succeeds("runuser -u owner -- tmux has-session", timeout=30)

    start_all()
    for machine in [server, bob, pc]:
        machine.wait_for_unit("multi-user.target")
    bob.wait_until_succeeds(http(80), timeout=60)

  '';
}
