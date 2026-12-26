# Un téléphone relié par le serveur d'un lien, comme une Freebox, d'après le fichier qu'elle lui a
# donné. Tout est vérifié avec du vrai trafic.
{ lib, loquetModule }:

let
  network = import ./network.nix { inherit lib loquetModule; };
  inherit (network) wireguard;
  inherit (wireguard) addresses endpoint keys;
  presharedKey = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=";
in
{
  name = "loquet-phone-file";

  nodes = {
    server = {
      imports = [ network.nodes.server ];
      environment.etc."preshared.key".text = presharedKey;
    };
    # Sans Loquet, seulement WireGuard.
    phone = { pkgs, ... }: {
      imports = [ (network.publicInterface "192.168.1.30") ];
      networking.wireguard.enable = true;
      environment.systemPackages = [ pkgs.wireguard-tools ];
    };
    pc = { pkgs, ... }: {
      imports = [
        network.nodes.pc
        (import ./echo.nix)
      ];
      environment.systemPackages = with pkgs; [
        python3
        tmux
        zbar
      ];
      services.loquet.memberPage.enable = true;
      users.users.owner = {
        password = "secret";
        extraGroups = [ "wheel" ];
      };
    };
  };

  testScript = import ./window.nix + ''
    import json

    PC, PHONE = "${addresses.pc}", "${addresses.alice}"
    KEY, PSK = "${keys.alice.private}", "${presharedKey}"

    def config(key, address, server="${keys.server.public}", extra=""):
        # Comme en donne une box : tout Internet, et son DNS.
        return (
            f"[Interface]\nPrivateKey = {key}\nAddress = {address}\nDNS = 192.0.2.53\n\n"
            f"[Peer]\nPublicKey = {server}\nEndpoint = ${endpoint}\nAllowedIPs = 0.0.0.0/0, 192.168.2.0/24\n{extra}"
        )

    def store(name, content):
        path = f"/home/owner/{name}"
        pc.succeed(f"printf %s {shlex.quote(content)} > {path}; chown owner {path}; chmod 600 {path}")

    def loquet(args, user="root"):
        return f"su {user} -c 'cd /home/owner; LANG=fr_FR.UTF-8 loquet {args} 2>&1'"

    def refused(args, explanation):
        status, output = pc.execute(loquet(args))
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)
        t.assertNotIn("telephone", pc.succeed(loquet("status")))

    def devices(member):
        groups = json.loads(pc.succeed(loquet("status --json")))["groups"]
        members = [m for g in groups for m in g["members"] if m["name"] == member]
        return {d["name"]: d["addresses"] for m in members for d in m["devices"]}

    def http(port):
        return f"curl -sf --noproxy '*' -m 3 http://{PC}:{port}/"

    start_all()
    for machine in [server, phone, pc]:
        machine.wait_for_unit("multi-user.target")
    server.succeed("wg set wg0 peer ${keys.alice.public} preshared-key /etc/preshared.key")
    store("pc.conf", config("${keys.pc.private}", f"{PC}/24"))
    store("telephone.conf", config(KEY, f"{PHONE}/32", extra=f"PresharedKey = {PSK}\n"))

    with subtest("sans lien vers ce serveur, il faut d'abord celui de ce PC"):
        refused("phone ethan telephone.conf", "Importe d'abord la config de ce PC")
        pc.succeed(loquet("import pc.conf --name freebox", user="owner"))

    with subtest("les mauvais fichiers sont refusés, et rien n'est ajouté"):
        refused("phone ethan pc.conf", "Ce fichier est celui de ce PC")
        # La même clé, sous une autre adresse.
        store("faux.conf", config("${keys.pc.private}", "10.90.0.77/32"))
        refused("phone ethan faux.conf", "Ce fichier est celui de ce PC")
        store("faux.conf", config(KEY, f"{PHONE}/32", server="${keys.bob.public}"))
        refused("phone ethan faux.conf", "Aucun de tes liens ne mène")
        store("faux.conf", config(KEY, "10.91.0.3/32"))
        refused("phone ethan faux.conf", "trop différente")
        store("faux.conf", config(KEY, f"{PHONE}/32, fd90::3/128"))
        refused("phone ethan faux.conf", "une seule adresse")
        store("faux.conf", config("", f"{PHONE}/32"))
        refused("phone ethan faux.conf", "PrivateKey est incorrect")
        status, output = pc.execute(loquet("phone ethan telephone.conf", user="owner"))
        t.assertIn("Mot de passe non donné", output)
        t.assertEqual(devices("ethan"), {})

    window = Window(pc)

    with subtest("dans l'interface : le fichier et la personne suffisent"):
        window.add("Ajouter un téléphone")
        window.sees("Ajouter un téléphone", "À qui")
        window.paste("'/home/owner/telephone.conf' ")
        window.keys("Tab")
        window.write("ethan")
        window.sees("ethan-telephone", "freebox", "Lien trouvé : lq-freebox")
        window.capture("fichier")
        window.keys("Enter")
        window.gives_password()
        window.sees("Agrandis cette fenêtre")
        window.tmux("resize-window", "-x", "120", "-y", "60")
        window.sees("Scanner un QR code")
        shown = window.reads_qr_code()
        window.keys("Enter")
        window.sees("Rien de nouveau n'est ouvert", "contient toujours la clé en clair", "Le garder")
        window.is_erased("█")
        window.tmux("resize-window", "-x", "100", "-y", "30")
        window.capture("après")
        t.assertEqual(devices("ethan"), {"ethan-telephone": [PHONE]})

    with subtest("le QR code ne mène qu'à ce PC, sans DNS"):
        t.assertTrue(shown.startswith(f"# Loquet = pc http://{PC}:7070/"), shown)
        t.assertNotIn("DNS", shown)
        t.assertEqual([l for l in shown.splitlines() if "AllowedIPs" in l], [f"AllowedIPs = {PC}/32"])
        t.assertEqual([l for l in shown.splitlines() if "Address" in l], [f"Address = {PHONE}/32"])

    with subtest("le téléphone joint ce qui est ouvert, et rien d'autre"):
        phone.succeed(f"install -d -m700 /etc/wireguard; cat > /etc/wireguard/loquet.conf << 'FIN'\n{shown}\nFIN")
        phone.succeed("wg-quick up loquet")
        phone.fail(http(80))
        pc.succeed(loquet("permission add freebox in tcp 80"), loquet("open freebox"))
        phone.wait_until_succeeds(http(80), timeout=60)
        phone.succeed(http(7070))
        phone.fail(http(3500))
        pc.succeed(loquet("close freebox"))
        phone.fail(http(80))

    with subtest("recommencer remontre le même téléphone, puis le fichier part si on le veut"):
        window.keys("Down", "Enter")
        window.sees("Fichier supprimé")
        pc.fail("test -e /home/owner/telephone.conf")
        store("telephone.conf", config(KEY, f"{PHONE}/32", extra=f"PresharedKey = {PSK}\n"))
        pc.succeed("LANG=fr_FR.UTF-8 loquet phone ethan /home/owner/telephone.conf > /root/out 2> /root/notes")
        t.assertEqual(pc.succeed("cat /root/out; rm /root/out").strip(), shown.strip())
        t.assertIn("contient toujours la clé", pc.succeed("cat /root/notes"))
        t.assertEqual(devices("ethan"), {"ethan-telephone": [PHONE]})

    with subtest("une adresse ne sert pas à deux appareils, ni un nom à deux téléphones"):
        status, output = pc.execute(loquet("phone zoe telephone.conf"))
        t.assertIn(f"a déjà cette adresse : {PHONE}, ethan-telephone (ethan)", output)
        store("autre.conf", config("${keys.bob.private}", "${addresses.bob}/32"))
        status, output = pc.execute(loquet("phone ethan autre.conf --name ethan-telephone"))
        t.assertIn("à une autre adresse", output)
        pc.succeed(loquet("group add amis"), loquet("group link amis lq-freebox"))
        status, output = pc.execute(loquet("phone ethan autre.conf"))
        t.assertIn("Plusieurs groupes passent par ce lien : amis, freebox", output)
        pc.succeed(loquet("phone ethan autre.conf --group amis"))
        t.assertEqual(devices("ethan"), {"ethan-telephone": [PHONE], "ethan-telephone-2": ["${addresses.bob}"]})

    with subtest("la clé du téléphone n'est restée nulle part"):
        pc.succeed("rm /home/owner/*.conf")
        for secret in [KEY, PSK]:
            pc.succeed(f"printf %s '{secret}' > /root/key")
            pc.fail("grep -raFf /root/key /var /home /run/loquetd /run/loquet /tmp")
            pc.fail("journalctl --no-pager -o export | grep -v COMMAND | grep -aFf /root/key")
  '';
}
