# Répond avec l'adresse du client, en TCP (HTTP) et en UDP.
{ pkgs, ... }:
let
  program = pkgs.writeText "echo.py" ''
    import socket, socketserver, threading

    class Tcp(socketserver.StreamRequestHandler):
        def handle(self):
            self.rfile.readline()
            body = self.client_address[0].removeprefix("::ffff:")
            self.wfile.write(f"HTTP/1.0 200 OK\r\n\r\n{body}".encode())

    class Drip(socketserver.StreamRequestHandler):
        def handle(self):
            while not threading.Event().wait(0.2):
                self.wfile.write(b"x")

    class Udp(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            sock.sendto(data, self.client_address)

    class TcpServer(socketserver.ThreadingTCPServer):
        address_family = socket.AF_INET6
        allow_reuse_address = True

    # Sans fils : socat finit par un paquet vide, à renvoyer en dernier.
    class UdpServer(socketserver.UDPServer):
        address_family = socket.AF_INET6

    servers = [TcpServer(("::", port), Tcp) for port in (80, 3500, 8080)]
    servers += [TcpServer(("::", 3600), Drip)]
    servers += [UdpServer(("::", port), Udp) for port in (5000, 5001)]
    for server in servers:
        threading.Thread(target=server.serve_forever).start()
  '';
in
{
  environment.systemPackages = [
    pkgs.curl
    pkgs.socat
  ];
  # Écoute avant le pare-feu et le réseau, pour voir tout accès trop précoce.
  systemd.services.echo = {
    wantedBy = [ "multi-user.target" ];
    before = [ "nftables.service" ];
    unitConfig.DefaultDependencies = false;
    serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${program}";
  };
}
