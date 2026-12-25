# Garde une connexion ouverte et note ce qu'elle reçoit.
import socket

drip = socket.create_connection(("10.90.0.2", 3600), 5)
drip.settimeout(None)
with open("/root/drip", "ab", 0) as log:
    while data := drip.recv(100):
        log.write(data)
