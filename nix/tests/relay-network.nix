# Le relais sur Internet, et deux box qui bloquent tout ce qui entre :
#
#   VLAN 1 ── boxa ──┐
#                    ├── Internet (VLAN 3) ── relay
#   VLAN 2 ── boxb ──┘
#
# `relay` n'a rien de Loquet : seulement Docker, l'image et relay/compose.yaml.
{ lib, relayImage }:

let
  relayAddress = "203.0.113.10";
  relayAddress6 = "2001:db8::10";

  static = interface: address: {
    networking = {
      useDHCP = false;
      extraHosts = lib.mkForce "";
      interfaces.${interface}.ipv4.addresses = lib.mkForce [
        {
          inherit address;
          prefixLength = 24;
        }
      ];
    };
  };

  box = vlan: lan: internet: {
    imports = [
      (static "eth1" lan)
      (static "eth2" internet)
    ];
    virtualisation.vlans = [
      vlan
      3
    ];
    networking = {
      primaryIPAddress = lib.mkForce internet;
      nftables.enable = true;
      # Rien n'entre qui ne réponde à une demande de la maison.
      firewall.filterForward = true;
      nat = {
        enable = true;
        externalInterface = "eth2";
        internalInterfaces = [ "eth1" ];
      };
    };
  };
in
{
  inherit relayAddress relayAddress6 static;

  nodes = {
    boxa = box 1 "192.168.1.1" "203.0.113.1";
    boxb = box 2 "192.168.2.1" "203.0.113.2";
    relay = { pkgs, ... }: {
      imports = [ (static "eth1" relayAddress) ];
      virtualisation = {
        # De quoi garder la capture.
        diskSize = 4096;
        vlans = [ 3 ];
        docker.enable = true;
      };
      networking = {
        primaryIPAddress = lib.mkForce relayAddress;
        interfaces.eth1.ipv6.addresses = [
          {
            address = relayAddress6;
            prefixLength = 64;
          }
        ];
      };
      environment = {
        etc = {
          "loquet-relay.tar.gz".source = relayImage;
          "relay/compose.yaml".source = ../../relay/compose.yaml;
        };
        systemPackages = [ pkgs.tcpdump ];
      };
    };
  };
}
