# Mes PC par WireGuard : les appareils que NixOS déclare, en plus de ceux du compte
# Tailscale. Leurs règles viennent de `loquetd rules`, avec celles des groupes permanents.
{ config, lib, ... }:

let
  cfg = config.services.loquet;
  address = import ./address.nix { inherit lib; };
  relayKeys = import ./relay-keys.nix { inherit lib; };

  members = lib.concatLists (
    lib.mapAttrsToList (
      group:
      { members, ... }:
      lib.concatLists (
        lib.mapAttrsToList (
          member:
          { devices, ... }:
          map (device: {
            inherit (device) addresses;
            path = "groups.${group}.members.${member}";
          }) (builtins.attrValues devices)
        ) members
      )
    ) cfg.groups
  );
in
{
  options.services.loquet.ownDevices = lib.mkOption {
    default = { };
    example.desktop = {
      link = "wg-pair";
      addresses = [ "10.77.0.1" ];
    };
    description = ''
      Les appareils de Mes PC joints par WireGuard, par nom. Tout est ouvert entre eux et ce PC,
      dans les deux sens, même pendant une coupure d'urgence. Ceux du compte Tailscale y sont déjà.
    '';
    type = lib.types.attrsOf (
      lib.types.submodule {
        options = relayKeys // {
          link = lib.mkOption {
            type = lib.types.str;
            example = "wg-pair";
            description = "Le nom du lien, parmi `services.loquet.links`, par lequel on joint l'appareil.";
          };

          addresses = lib.mkOption {
            type = lib.types.nonEmptyListOf address.type;
            example = [ "10.77.0.1" ];
            description = "Les adresses de l'appareil sur ce lien.";
          };
        };
      }
    );
  };

  config = lib.mkIf cfg.enable {
    assertions = lib.concatLists (
      lib.mapAttrsToList (
        name: device:
        let
          ownAddresses = cfg.links.${device.link}.addresses or [ ];
          unreachable = builtins.filter (
            other: !lib.any (own: address.isIPv6 own == address.isIPv6 other) ownAddresses
          ) device.addresses;
          sharesAddress = other: lib.intersectLists device.addresses other.addresses != [ ];
          others =
            map (member: member.path) (builtins.filter sharesAddress members)
            ++ map (other: "ownDevices.${other}") (
              builtins.attrNames (lib.filterAttrs (_: sharesAddress) (removeAttrs cfg.ownDevices [ name ]))
            );
        in
        [
          {
            assertion = cfg.links ? ${device.link};
            message = "services.loquet.ownDevices.${name}.link : le lien « ${device.link} » n'existe pas dans services.loquet.links.";
          }
          {
            assertion = !(cfg.links ? ${device.link}) || unreachable == [ ];
            message = ''
              services.loquet.ownDevices.${name} : ${lib.concatStringsSep ", " unreachable} est injoignable par le
              lien « ${device.link} ». Ce PC doit y avoir une adresse de la même famille, IPv4 ou IPv6.
            '';
          }
          {
            assertion = others == [ ];
            message = ''
              services.loquet.ownDevices.${name} a une adresse déjà donnée dans services.loquet :
              ${lib.concatStringsSep ", " others}. Un appareil de Mes PC a tous les accès : il ne peut pas
              être aussi celui d'un membre.
            '';
          }
        ]
      ) cfg.ownDevices
    );
  };
}
