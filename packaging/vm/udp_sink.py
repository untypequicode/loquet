# Un octet dans /root/udp pour chaque paquet arrivé.
import socket

sink = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
sink.bind(("::", 5000))
while True:
    sink.recv(2048)
    with open("/root/udp", "ab") as log:
        log.write(b"x")
