# Réseau commun aux tests :
#
#   alice, bob ──┐
#                ├── « Internet » (VLAN 1) ── server (WireGuard)
#   pc ──────────┘
#   pc ── réseau local (VLAN 2) ── neighbor
#
# Les membres (alice, bob) sont déjà connectés au serveur. Le PC protégé y a sa
# place réservée, mais c'est à Loquet de monter son lien : `wireguard` contient
# ce qu'il lui faut.
#
# Clés sans valeur, réservées à ces tests.
{ lib, loquetModule }:

let
  keys = {
    server = {
      private = "uC/RXkmAEwTFO7hGnt14n7KXQk4QkUWaZGvGUGh5FHA=";
      public = "8wRKHSUnkHMSMYp0ObY0uTXmsjnKSZXvzldchvmGGiY=";
    };
    pc = {
      private = "QKZPsk1fjonQwFsyq10AM4fqb10TBei86CcIouhevmw=";
      public = "4JkEcRvOMyJ1qf0P86Ia0+Gtd++sf3UW6IPQgiaCN3M=";
    };
    alice = {
      private = "wKqsmOFqp/TuuuMlMyxSX+yg+AbNH6IfIopKpRPADWc=";
      public = "YpoG92nYGaoZysOxoLcvndsiWL3RsnVZ+YPrsroC1Dc=";
    };
    bob = {
      private = "2HlnBtljDovki0uTxqq6GvwKsqG2fRGiEzK6jA9HiUg=";
      public = "QfcdgfMDE1opQGr8hoP24oUF8aBFPMlYv2odI8o0JHo=";
    };
  };

  # Adresses sur le lien.
  addresses = {
    pc = "10.90.0.2";
    alice = "10.90.0.3";
    bob = "10.90.0.4";
  };
  addresses6 = {
    pc = "fd90::2";
    alice = "fd90::3";
    bob = "fd90::4";
  };

  port = 51820;
  serverAddress = "192.168.1.10";
  neighborAddress = "192.168.2.30";
  pcLocalAddress = "192.168.2.20";

  # Le serveur et les membres savent joindre le réseau local du PC : si un membre
  # n'y arrive pas, c'est que le PC l'a bloqué, pas qu'il manque une route.
  localNetwork = "192.168.2.0/24";

  # `mkForce` écarte les adresses que le cadre de test ajoute de lui-même.
  staticInterface =
    name: address:
    { lib, ... }:
    {
      networking = {
        useDHCP = false;
        interfaces.${name}.ipv4.addresses = lib.mkForce [
          {
            inherit address;
            prefixLength = 24;
          }
        ];
      };
    };

  publicInterface = address: {
    imports = [ (staticInterface "eth1" address) ];
    virtualisation.vlans = [ 1 ];
    networking.primaryIPAddress = lib.mkForce address;
  };

  member = name: address: {
    imports = [ (publicInterface address) ];
    networking.wireguard.interfaces.wg0 = {
      ips = [
        "${addresses.${name}}/32"
        "${addresses6.${name}}/128"
      ];
      privateKey = keys.${name}.private;
      peers = [
        {
          publicKey = keys.server.public;
          endpoint = "${serverAddress}:${toString port}";
          allowedIPs = [
            "10.90.0.0/24"
            "fd90::/64"
            localNetwork
          ];
          persistentKeepalive = 5;
        }
      ];
    };
  };
in
{
  inherit
    neighborAddress
    pcLocalAddress
    publicInterface
    serverAddress
    ;

  wireguard = {
    inherit addresses addresses6 keys;
    endpoint = "${serverAddress}:${toString port}";
  };

  nodes = {
    server = {
      imports = [ (publicInterface serverAddress) ];
      boot.kernel.sysctl = {
        "net.ipv4.ip_forward" = 1;
        "net.ipv6.conf.all.forwarding" = 1;
      };
      networking = {
        firewall.allowedUDPPorts = [ port ];
        wireguard.interfaces.wg0 = {
          listenPort = port;
          privateKey = keys.server.private;
          peers = map (name: {
            publicKey = keys.${name}.public;
            allowedIPs = [
              "${addresses.${name}}/32"
              "${addresses6.${name}}/128"
            ]
            ++ lib.optional (name == "pc") localNetwork;
          }) (builtins.attrNames addresses);
        };
      };
    };

    pc = { pkgs, ... }: {
      imports = [
        loquetModule
        (staticInterface "eth1" "192.168.1.20")
        (staticInterface "eth2" pcLocalAddress)
      ];
      virtualisation.vlans = [
        1
        2
      ];
      networking.primaryIPAddress = lib.mkForce "192.168.1.20";
      # Le cadre de test y déclare chaque machine, ce qui prendrait les noms des membres.
      networking.extraHosts = lib.mkForce "";
      i18n.defaultLocale = "fr_FR.UTF-8";
      environment.systemPackages = [ pkgs.wireguard-tools ];
      services.loquet = {
        enable = true;
        users = [ "owner" ];
      };
      users.users.owner.isNormalUser = true;
      users.users.stranger.isNormalUser = true;
    };

    alice = member "alice" "192.168.1.30";
    bob = member "bob" "192.168.1.40";

    neighbor = {
      imports = [ (staticInterface "eth1" neighborAddress) ];
      virtualisation.vlans = [ 2 ];
      networking = {
        primaryIPAddress = lib.mkForce neighborAddress;
        interfaces.eth1.ipv4.routes = [
          {
            address = "10.90.0.0";
            prefixLength = 24;
            via = pcLocalAddress;
          }
        ];
      };
    };
  };
}
