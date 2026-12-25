# terminal.py <commande> <ligne> : la lance sur un vrai terminal, et y tape cette ligne.
import os, pty, select, sys, time

pid, terminal = pty.fork()
if pid == 0:
    os.execvp("sh", ["sh", "-c", sys.argv[1]])
is_sent, end = False, time.time() + 60
while time.time() < end:
    if not select.select([terminal], [], [], 1)[0]:
        if not is_sent:
            os.write(terminal, sys.argv[2].encode() + b"\n")
            is_sent = True
        continue
    try:
        data = os.read(terminal, 4096)
    except OSError:
        break
    if not data:
        break
    sys.stdout.write(data.decode(errors="replace"))
