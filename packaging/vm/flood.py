# Environ 1000 paquets par seconde, pour voir le plus petit trou.
import socket, sys, time

flood = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    try:
        flood.sendto(b"x", (sys.argv[1], int(sys.argv[2])))
    except OSError:
        pass
    time.sleep(0.001)
