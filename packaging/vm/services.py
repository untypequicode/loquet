# 80 et 3500 : une page. 3600 : des données sans arrêt.
import functools, http.server, socket, socketserver, threading, time


class Web(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


class Drip(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            self.wfile.write(b"x")
            time.sleep(0.2)


class DripServer(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True
    daemon_threads = True


page = functools.partial(http.server.SimpleHTTPRequestHandler, directory="/srv/loquet-test")
for port in (80, 3500):
    threading.Thread(target=Web(("::", port), page).serve_forever).start()
threading.Thread(target=DripServer(("::", 3600), Drip).serve_forever).start()
