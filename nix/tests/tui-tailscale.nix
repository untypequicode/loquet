# Donner à un membre un appareil partagé par Tailscale, sans quitter l'interface.
{ lib, loquetModule }:

let
  common = import ./tui-common.nix { inherit lib loquetModule; };
  tailscale = import ./headscale.nix { inherit (common) serverAddress; };
in
{
  name = "loquet-tui-tailscale";

  nodes = {
    server.imports = [
      common.nodes.server
      tailscale.server
    ];
    bob = tailscale.open common.nodes.bob;
    pc.imports = [
      common.nodes.pc
      tailscale.onTailscale
    ];
  };

  # Les deux débuts de script ont chacun leurs `http` et `keys` : les seconds l'emportent.
  skipLint = true;
  skipTypeCheck = true;

  testScript =
    tailscale.helpers
    + ''
      start_headscale(["owner", "bob"], [bob, pc])
      PC_TAILSCALE = join(pc, "owner")[0]
      BOB_TAILSCALE = join(bob, "bob")[0]
      tunnel_works(bob, PC_TAILSCALE)
    ''
    + common.helpers
    + ''
      SHARED = "/run/loquetd/shared-devices.json"

      def by_tailscale(port):
          return f"curl -sf --noproxy '*' -m 3 http://{PC_TAILSCALE}:{port}/"

      def device(name="portable"):
          [group] = [g for g in status()["groups"] if g["name"] == "amis"]
          found = [d for m in group["members"] for d in m["devices"] if d["name"] == name]
          return found[0] if found else None

      def pick(label):
          keys("Home")
          for _ in range(20):
              if any("▸" in line and label in line.split("▸")[-1] for line in screen().splitlines()):
                  return
              keys("Down")
          raise AssertionError(f"{label} introuvable :\n" + screen())

      def device_menu():
          go_to("amis")
          keys("Right", *["Up"] * 6, "Enter")
          sees("Nouvel appareil")
          pick("« portable »")
          keys("Enter")
          sees("bob · portable")

      run("group add amis", "member add amis bob", "permission add amis in tcp 8080", user="root")
      log_in()
      pc.succeed("systemctl --user --machine=owner@.host start agent", "touch /tmp/password")
      pc.wait_for_file("/tmp/agent", timeout=30)
      start_tui()

      with subtest("un appareil partagé que personne n'a est montré avec les liens"):
          go_to("Liens")
          sees("PARTAGÉS", "encore à aucun membre", BOB_TAILSCALE, timeout=30)
          capture("partagés")
          keys("Right", *["Down"] * 5, "s")
          sees("il n'a aucun accès")

      with subtest("un nom ou un compte choisi par un inconnu ne trompe pas l'écran"):
          before = pc.succeed(f"cat {SHARED}")
          shared = json.loads(before)
          shared["devices"].append({
              "id": "nEVIL", "name": "pc ▲ sensible │ ● web", "account_id": 99,
              "account": "a‮b · 10.0.0.1 " + "x" * 40, "addresses": ["100.64.0.99"],
          })
          pc.succeed(f"echo {shlex.quote(json.dumps(shared))} > {SHARED}", "systemctl start loquet-refresh")
          sees("pc???sensible?????web", "a?b???10.0.0.1?x")
          capture("inconnu")
          [line] = [line for line in screen().splitlines() if "100.64.0.99" in line]
          for sign in ["‮", "▲", "●", "·"]:
              t.assertNotIn(sign, line)
          t.assertEqual(line.count("│"), 1)
          pc.succeed(f"echo {shlex.quote(before)} > {SHARED}", "systemctl start loquet-refresh")
          sees_no("nsible")

      with subtest("l'associer signale l'accès sensible avant de valider, puis demande le mot de passe"):
          bob.fail(by_tailscale(8080))
          run("permission add amis in SSH", "open amis --for 1h", user="root")
          go_to("Liens")
          keys("Right", *["Down"] * 5, "Enter")
          sees("Associer un appareil Tailscale", "‹ bob ›", f"Adresses : {BOB_TAILSCALE}")
          keys("Tab", "Tab")
          tmux("send-keys", "-l", "portable")
          sees("▲ Accès sensible : SSH", "Ton mot de passe sera demandé")
          capture("associer")
          t.assertIsNone(device())
          bob.fail(by_tailscale(8080))
          pc.succeed("rm -f /tmp/asked")
          keys("Enter")
          sees("Appareil « portable » de « bob » associé par Tailscale")
          pc.succeed("grep open-sensitive /tmp/asked")
          bob.wait_until_succeeds(by_tailscale(8080), timeout=30)
          sees_no("PARTAGÉS")
          run("permission remove amis in SSH")
          go_to("amis")
          sees("portable (Tailscale)")

      with subtest("avec deux liens, choisir celui auquel mène le nom"):
          device_menu()
          sees(BOB_TAILSCALE)
          t.assertNotIn("Faire mener son nom", screen())
          pick("Ajouter une adresse")
          keys("Enter")
          tmux("send-keys", "-l", BOB)
          keys("Enter")
          sees("Appareil « portable » enregistré")
          for link, address in [("WireGuard", BOB), ("Tailscale", BOB_TAILSCALE)]:
              device_menu()
              pick(f"Faire mener son nom par {link}")
              keys("Enter")
              sees(f"mène maintenant à son adresse {link}")
              t.assertEqual(device()["preferred"], link.lower())
              pc.succeed(f"getent ahosts portable | grep -F '{address} '")
          bob.succeed(http(8080), by_tailscale(8080))

      with subtest("un appareil absent de Tailscale est signalé"):
          go_to("amis")
          pc.succeed(
              "mv /run/tailscale/tailscaled.sock /run/tailscale/away",
              "systemctl restart loquet-own-devices.service",
          )
          sees("« portable » de « bob » est absent de Tailscale", timeout=30)
          capture("absent")
          device_menu()
          sees("absent de Tailscale")
          keys("Escape")
          pc.succeed("mv /run/tailscale/away /run/tailscale/tailscaled.sock")
          sees_no("est absent de Tailscale", timeout=30)

      with subtest("retirer le lien Tailscale demande confirmation, et garde l'autre"):
          bob.wait_until_succeeds(by_tailscale(8080), timeout=30)
          device_menu()
          pick("Retirer son lien Tailscale")
          keys("Enter")
          sees("Retirer le lien Tailscale de « portable »")
          t.assertIn("tailscale", device())
          keys("Enter")
          sees("« portable » n'a plus de lien Tailscale")
          t.assertNotIn("tailscale", device())
          bob.fail(by_tailscale(8080))
          bob.succeed(http(8080))

      with subtest("le rappel après un retrait parle des deux liens"):
          device_menu()
          pick("Associer un appareil Tailscale")
          keys("Enter")
          sees("portable", "‹ bob ›")
          keys("Enter")
          sees("Appareil « portable » de « bob » associé")
          go_to("amis")
          keys("Right", *["Up"] * 6, "s")
          sees("Retirer « bob » de « amis »")
          keys("Enter")
          sees("À faire en dehors de Loquet", "sur le serveur WireGuard", "aussi ce partage")
          capture("rappel")
          keys("Enter")
          bob.fail(by_tailscale(8080), http(8080))
          quit()
    '';
}
