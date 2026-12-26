# L'interface dans un vrai terminal, pour les tests qui y tapent sur plusieurs machines. Il leur
# faut tmux, et python3 et zbar pour lire un QR code.
''
  import shlex
  import time

  class Window:
      """L'interface dans un vrai terminal, que l'on lit et où l'on tape."""

      def __init__(self, machine):
          self.machine = machine
          machine.wait_until_tty_matches("1", "login: ")
          machine.send_chars("owner\n")
          machine.wait_until_tty_matches("1", "Password: ")
          machine.send_chars("secret\n")
          machine.wait_until_succeeds("pgrep -u owner -t tty1 bash")
          machine.send_chars("tmux -u new-session -d -x 100 -y 30 'bash --norc'\n")
          machine.wait_until_succeeds("runuser -u owner -- tmux has-session", timeout=30)
          self.start()

      def start(self):
          self.tmux("send-keys", "clear; LANG=fr_FR.UTF-8 loquet; echo code=$?", "Enter")
          self.sees("GROUPES")

      def tmux(self, *args):
          return self.machine.succeed("runuser -u owner -- tmux -u " + shlex.join(args))

      def screen(self, *options):
          return self.tmux("capture-pane", "-p", *options).replace(" ", " ")

      def wait_for(self, condition, timeout=30):
          end = time.monotonic() + timeout
          while not condition(self.screen()):
              if time.monotonic() > end:
                  raise AssertionError("écran inattendu :\n" + self.screen())
              time.sleep(0.3)

      def sees(self, *texts, timeout=30):
          # Un long message continue sur la ligne suivante, dans un cadre.
          def flat(shown):
              return " ".join(shown.replace("│", " ").split())
          self.wait_for(lambda shown: all(text in flat(shown) for text in texts), timeout)

      def sees_no(self, text, timeout=30):
          self.wait_for(lambda shown: text not in shown, timeout)

      def keys(self, *names):
          for name in names:
              self.tmux("send-keys", name)
              time.sleep(0.2)

      def write(self, text):
          self.tmux("send-keys", "-l", text)
          time.sleep(0.3)

      def paste(self, text):
          """Comme un terminal : le texte arrive entouré, s'il le demande."""
          self.machine.succeed(f"printf %b {shlex.quote(text)} > /tmp/pasted; chmod 644 /tmp/pasted")
          self.tmux("load-buffer", "/tmp/pasted")
          self.tmux("paste-buffer", "-p", "-r", "-d")
          self.machine.succeed("rm /tmp/pasted")
          time.sleep(0.3)

      def pick(self, label):
          self.keys("Home")
          for _ in range(20):
              lines = self.screen().splitlines()
              if any("▸" in line and label in line.split("▸")[-1] for line in lines):
                  return self.keys("Enter")
              self.keys("Down")
          raise AssertionError(f"{label} introuvable :\n" + self.screen())

      def add(self, label):
          self.keys("a")
          self.sees("Nouveau groupe")
          self.pick(label)

      def go_to_relays(self):
          self.keys("Escape", "Left", *["Down"] * 8)
          self.sees("RELAIS")

      def gives_password(self):
          self.wait_for(lambda shown: shown.rstrip().endswith(("Password:", "Mot de passe :")))
          self.keys("secret", "Enter")

      def capture(self, title):
          print(f"ÉCRAN {title}\n{self.screen()}")

      def is_erased(self, text):
          """Ni à l'écran, ni dans l'historique du terminal."""
          self.sees_no(text)
          t.assertNotIn(text, self.screen("-S", "-"))

      def reads_qr_code(self):
          """Comme un téléphone. Il ne reste pas sur le disque de cette machine."""
          rows = [row for row in self.screen().splitlines()[2:] if any(c in row for c in "█▀▄")]
          size = max(len(row) for row in rows) + 4
          bits = []
          for row in ["", "", *rows, "", ""]:
              row = row.ljust(size)
              bits.append("".join("1" if c in "█▀" else "0" for c in row))
              bits.append("".join("1" if c in "█▄" else "0" for c in row))
          # Quatre points par carré, agrandis là-bas : la ligne de commande serait trop longue.
          script = (
              "import sys; lines = [str().join(c * 4 for c in l.strip()) for l in sys.stdin for _ in range(4)]; "
              "print('P1', len(lines[0]), len(lines)); print('\\n'.join(lines))"
          )
          self.machine.succeed("cat > /root/bits << 'FIN'\n" + "\n".join(bits) + "\nFIN")
          self.machine.succeed(f'python3 -c "{script}" < /root/bits > /root/qr.pbm; rm /root/bits')
          return self.machine.succeed("zbarimg -q --raw /root/qr.pbm; rm /root/qr.pbm")

''
