# Joue une scène dans un vrai terminal, et l'enregistre au format asciicast v2 pour le site.
#
#   film scène.json sortie.cast
#
# Une scène : {"cols", "rows", "env", "steps"}. Chaque étape est l'une de :
#   {"type": "loquet status"}     tapé lettre par lettre, puis Entrée, puis on attend l'invite
#   {"answer": "secret"}          tapé d'un coup, puis Entrée, sans attendre l'invite
#   {"key": "\u001b[B"}           une touche, telle quelle
#   {"wait": "texte"}             jusqu'à ce que ce texte s'affiche
#   {"prompt": true}              jusqu'à l'invite
#   {"pause": 1.5}
import fcntl, json, os, pty, select, struct, sys, termios, time

PROMPT = "\x1b[1;32m$\x1b[0m "
TIMEOUT = 60

scene = json.load(open(sys.argv[1]))
cols, rows = scene["cols"], scene["rows"]
environment = {
    **os.environ,
    "TERM": "xterm-256color",
    "LANG": "fr_FR.UTF-8",
    "PS1": r"\[\e[1;32m\]$\[\e[0m\] ",
    "PROMPT_COMMAND": "",
    "HISTFILE": "",
    **scene.get("env", {}),
}

child, terminal = pty.fork()
if child == 0:
    os.execvpe("bash", ["bash", "--norc", "--noprofile"], environment)
fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

start = time.monotonic()
events = []
seen = ""  # Ce qui s'est affiché depuis la dernière attente.
pending = b""


def listen(seconds):
    """Note tout ce qui s'affiche pendant ce temps."""
    global seen, pending
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        if not select.select([terminal], [], [], left)[0]:
            return
        pending += os.read(terminal, 65536)
        try:
            text, pending = pending.decode(), b""
        except UnicodeDecodeError:
            continue  # Un caractère coupé en deux.
        # Un vrai terminal dit où est son curseur quand on le lui demande.
        for _ in range(text.count("\x1b[6n")):
            os.write(terminal, b"\x1b[1;1R")
        seen += text
        events.append([round(time.monotonic() - start, 3), "o", text])


def wait_for(text):
    global seen
    end = time.monotonic() + TIMEOUT
    while text not in seen:
        if time.monotonic() > end:
            sys.exit(f"jamais vu : {text!r}\n{seen}")
        listen(0.1)
    seen = seen[seen.index(text) + len(text):]


def send(text):
    os.write(terminal, text.encode())


wait_for(PROMPT)
for step in scene["steps"]:
    if "type" in step:
        listen(0.4)
        for letter in step["type"]:
            send(letter)
            listen(0.035)
        listen(0.3)
        seen = ""
        send("\r")
        if step.get("wait", True) is True:
            wait_for(PROMPT)
    elif "answer" in step:
        listen(0.6)
        seen = ""
        send(step["answer"] + "\r")
    elif "key" in step:
        send(step["key"])
    elif "wait" in step:
        wait_for(step["wait"])
    elif "prompt" in step:
        wait_for(PROMPT)
    elif "pause" in step:
        listen(step["pause"])
listen(0.5)

with open(sys.argv[2], "w") as file:
    header = {"version": 2, "width": cols, "height": rows, "idle_time_limit": 2}
    print(json.dumps(header), file=file)
    for event in events:
        print(json.dumps(event, ensure_ascii=False), file=file)
os.close(terminal)
