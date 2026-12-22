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
loquetModule:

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

  # Adresses dans le tunnel.
  addresses = {
    pc = "10.90.0.2";
    alice = "10.90.0.3";
    bob = "10.90.0.4";
  };

  port = 51820;
  serverAddress = "192.168.1.10";

  publicInterface = address: {
    virtualisation.vlans = [ 1 ];
    networking = {
      useDHCP = false;
      interfaces.eth1.ipv4.addresses = [
        {
          inherit address;
          prefixLength = 24;
        }
      ];
    };
  };

  member = name: address: {
    imports = [ (publicInterface address) ];
    networking.wireguard.interfaces.wg0 = {
      ips = [ "${addresses.${name}}/32" ];
      privateKey = keys.${name}.private;
      peers = [
        {
          publicKey = keys.server.public;
          endpoint = "${serverAddress}:${toString port}";
          allowedIPs = [ "10.90.0.0/24" ];
          persistentKeepalive = 5;
        }
      ];
    };
  };
in
{
  wireguard = {
    inherit addresses keys;
    endpoint = "${serverAddress}:${toString port}";
  };

  nodes = {
    server = {
      imports = [ (publicInterface serverAddress) ];
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
      networking = {
        firewall.allowedUDPPorts = [ port ];
        wireguard.interfaces.wg0 = {
          listenPort = port;
          privateKey = keys.server.private;
          peers = map (name: {
            publicKey = keys.${name}.public;
            allowedIPs = [ "${addresses.${name}}/32" ];
          }) (builtins.attrNames addresses);
        };
      };
    };

    pc = {
      imports = [ loquetModule ];
      virtualisation.vlans = [
        1
        2
      ];
      networking = {
        useDHCP = false;
        interfaces.eth1.ipv4.addresses = [
          {
            address = "192.168.1.20";
            prefixLength = 24;
          }
        ];
        interfaces.eth2.ipv4.addresses = [
          {
            address = "192.168.2.20";
            prefixLength = 24;
          }
        ];
      };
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
      virtualisation.vlans = [ 2 ];
      networking = {
        useDHCP = false;
        interfaces.eth1.ipv4.addresses = [
          {
            address = "192.168.2.30";
            prefixLength = 24;
          }
        ];
      };
    };
  };
}
