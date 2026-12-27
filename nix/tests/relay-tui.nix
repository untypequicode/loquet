# Le relais depuis l'interface seulement : le rejoindre, inviter, répondre, ajouter un téléphone,
# annuler. Avec un vrai relais, deux PC et un téléphone derrière des box.
{
  lib,
  loquetModule,
  relayImage,
}:

let
  relayNetwork = import ./relay-network.nix { inherit lib relayImage; };
  inherit (relayNetwork) relayAddress static;

  computer =
    vlan: address:
    { pkgs, ... }:
    {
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
      environment.systemPackages = with pkgs; [
        python3
        tmux
        zbar
      ];
      services.loquet = {
        enable = true;
        users = [ "owner" ];
      };
      users.users.owner = {
        isNormalUser = true;
        password = "secret";
        extraGroups = [ "wheel" ];
      };
    };
in
{
  name = "loquet-relay-tui";

  nodes = {
    inherit (relayNetwork.nodes) boxa boxb relay;
    pc = computer 1 "192.168.1.20";
    bob = computer 2 "192.168.2.40";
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

  testScript = import ./window.nix + ''
    codes = []

    def compose(args):
        return f"cd /etc/relay && docker compose {args}"

    def loquet(args):
        return f"su owner -c 'LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def http(host, port=80):
        return f"curl -sf --noproxy '*' -m 3 http://{host}:{port}/"

    def code_in(window):
        """Le code affiché, d'un seul tenant : le terminal sait que c'est une seule ligne."""
        window.sees("Code pour", "loquet1-")
        t.assertGreater(sum("loquet1-" in line or len(line) == 100 for line in window.screen().splitlines()), 1)
        time.sleep(0.5)
        [code] = [line.strip() for line in window.screen("-J").splitlines() if "loquet1-" in line]
        codes.append(code)
        return code

    def stop_relay():
        relay.succeed(compose("stop"))

    def start_relay():
        relay.succeed(compose("start"))

    start_all()
    for machine in [boxa, boxb, relay, phone, pc, bob]:
        machine.wait_for_unit("multi-user.target")
    relay.wait_for_unit("docker.service")
    relay.succeed("docker load < /etc/loquet-relay.tar.gz", compose("up -d --no-build --wait"))
    first = relay.succeed(compose("exec -T loquet-relay loquet-relay invite ${relayAddress} 2>/dev/null"))
    first = next(word for word in first.split() if word.startswith("loquet1-"))
    codes.append(first)
    here, there = Window(pc), Window(bob)

    with subtest("rejoindre le relais, avec un code collé en plusieurs lignes"):
        here.go_to_relays()
        here.sees("Aucun relais", "pour en rejoindre un")
        here.capture("sans relais")
        here.keys("a", "Enter")
        here.sees("Rejoindre un relais", "Colle ici le code")
        here.paste(first[:60] + "\\n" + first[60:120] + "\\n" + first[120:] + "\\n")
        here.capture("rejoindre")
        here.keys("Enter")
        here.sees("Ce PC est sur le relais, par le lien « lq-relais »", "Tu peux inviter quelqu'un")
        here.keys("Enter")
        here.sees("lq-relais", "tu l'administres")

    with subtest("inviter : le mot de passe, puis le code, qui s'efface"):
        here.add("Inviter quelqu'un")
        here.write("bob")
        here.keys("Tab", "Tab")
        here.write("x")
        here.keys("Enter")
        here.sees("Durée invalide")
        here.keys("BSpace", "Enter")
        here.gives_password()
        code = code_in(here)
        here.capture("code")
        here.keys("x")
        here.sees("loquet1-")
        here.keys("Enter")
        here.is_erased("loquet1-")
        here.sees("bob: invité, pas encore de réponse (reste 24 h)")
        here.capture("invité")

    with subtest("répondre depuis l'autre PC, et chacun voit l'autre arriver"):
        there.add("Rejoindre un relais")
        there.paste(code[:-3])
        there.keys("Enter")
        there.sees("Ce n'est pas un code d'invitation")
        there.write(code[-3:])
        there.keys("Enter")
        there.gives_password()
        there.sees("« relais-pc » est maintenant un membre", "Rien ne lui est ouvert")
        there.capture("membre")
        there.keys("Enter")
        there.sees("relais-pc: relais-pc-pc")
        here.sees("bob: bob-pc")
        here.sees_no("invité")

    with subtest("annuler une invitation"):
        here.add("Inviter quelqu'un")
        here.write("zoé")
        here.keys("Enter")
        here.gives_password()
        code_in(here)
        here.keys("Enter")
        here.sees("zoé: invité")
        here.keys("Right", "Down")
        here.wait_for(lambda shown: any("▸" in l and "zoé: invité" in l for l in shown.splitlines()))
        here.keys("s")
        here.sees("en attente avec « zoé »", "Échap revenir")
        here.keys("Enter")
        here.sees("Annulé : rien n'a été ajouté")
        here.sees_no("zoé: invité")
        t.assertNotIn("zoé", pc.succeed(loquet("status")))

    with subtest("un téléphone : son QR code se lit vraiment, et ne reste pas à l'écran"):
        pc.succeed(loquet("permission add relais in tcp 80"), loquet("open relais"))
        here.keys("Escape", "Left", *["Up"] * 8, "Right", "Enter")
        here.sees("bob", "Ajouter un téléphone (QR code)", "Lui donner un code pour son PC")
        here.capture("menu de bob")
        here.pick("Ajouter un téléphone")
        here.sees("Ajouter un téléphone", "bob", "l'application WireGuard")
        here.keys("Enter")
        here.gives_password()
        here.sees("Agrandis cette fenêtre")
        here.tmux("resize-window", "-x", "120", "-y", "60")
        here.sees("Scanner un QR code")
        config = here.reads_qr_code()
        key = config.split("PrivateKey = ")[1].split()[0]
        here.keys("Enter")
        here.sees("« bob-telephone » est ajouté", "n'est gardé nulle part")
        here.is_erased("█")
        here.keys("Enter")
        here.tmux("resize-window", "-x", "100", "-y", "30")
        phone.succeed(f"install -d -m700 /etc/wireguard; cat > /etc/wireguard/loquet.conf << 'FIN'\n{config}\nFIN")
        phone.succeed("wg-quick up loquet")
        PC = config.split("AllowedIPs = ")[2].split("/")[0]
        phone.wait_until_succeeds(http(PC), timeout=60)
        phone.fail(http(PC, 3500))

    with subtest("un relais muet ne fige rien, et l'attente s'annule"):
        stop_relay()
        here.add("Inviter quelqu'un")
        here.write("dave")
        here.keys("Enter")
        here.gives_password()
        here.sees("Le relais est contacté")
        here.capture("attente")
        here.keys("!")
        here.sees("Couper tout de suite", timeout=3)
        here.keys("Escape")
        here.sees("Le relais est contacté", timeout=3)
        here.keys("Escape")
        here.sees("Annulé : rien n'a été ajouté", timeout=10)
        t.assertNotIn("dave", pc.succeed(loquet("relay list"), loquet("status")))

        here.keys("Escape", "Left", *["Up"] * 8, "Right", "Enter")
        here.pick("Ajouter un téléphone")
        here.keys("Enter")
        here.gives_password()
        here.sees("Le relais est contacté")
        here.keys("Escape")
        here.sees("Annulé : rien n'a été ajouté", timeout=10)
        t.assertNotIn("telephone-2", pc.succeed(loquet("status")))
        t.assertNotIn("telephone2", pc.succeed(loquet("status")))

    with subtest("sans réponse du relais, ce qui était écrit revient"):
        here.add("Inviter quelqu'un")
        here.write("bob")
        here.keys("Enter")
        here.gives_password()
        here.sees("Le relais ne répond pas. L'invitation est annulée", "bob", timeout=60)
        start_relay()
        here.keys("Enter")
        here.gives_password()
        code = code_in(here)
        here.keys("Enter")

    with subtest("répondre peut s'annuler, ou finir sans l'interface"):
        stop_relay()
        for goes_on in [False, True]:
            there.add("Rejoindre un relais")
            there.write(code)
            there.keys("Tab")
            there.write("relais-pc")
            there.keys("Enter")
            there.gives_password()
            there.sees("Le relais est contacté", "laisser faire")
            if goes_on:
                there.keys("Enter")
                there.sees("Loquet continue")
                there.go_to_relays()
                there.sees("relais-pc: t'a invité, en attente de son PC")
            else:
                there.keys("Escape")
                there.sees("Annulé : rien n'a été ajouté")
                t.assertNotIn("invité", bob.succeed(loquet("relay list")))
        start_relay()
        # Loquet a fini seul.
        there.sees_no("t'a invité", timeout=120)
        there.sees("relais-pc: relais-pc-pc")

    with subtest("supprimer un lien dont le relais n'existe plus"):
        here.go_to_relays()
        here.keys("Right", "Home", *["Up"] * 6, "s", "Enter")
        here.sees("Ces membres sont encore joints par ce relais")
        stop_relay()
        pc.succeed(loquet("group remove relais"))
        here.keys("Escape")
        here.sees("doit encore oublier")
        here.keys("s", "Enter")
        here.sees("Le relais doit encore oublier des PC retirés", "supprimer quand même")
        here.capture("supprimer quand même")
        here.keys("Enter")
        here.sees("Lien « lq-relais » supprimé", "Aucun relais")
        phone.fail(http(PC))

    with subtest("ni code ni clé dans l'historique du terminal, les journaux ou les fichiers"):
        for window in [here, there]:
            window.keys("Escape", "Escape", "q")
            window.sees("code=0")
            shown = window.screen("-J", "-S", "-")
            for text in ["loquet1-", "█", key]:
                t.assertNotIn(text, shown)
        for machine in [pc, bob]:
            for code in codes:
                machine.fail(f"journalctl --no-pager -o cat | grep -v COMMAND | grep -F -- '{code[8:]}'")
        pc.succeed(f"printf %s '{key}' > /root/key")
        pc.fail("grep -raFf /root/key /var /home /run/loquetd /run/loquet /tmp")
        pc.fail("journalctl --no-pager -o export | grep -aFf /root/key")
  '';
}
