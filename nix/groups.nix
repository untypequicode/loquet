# Les groupes permanents : qui, par quel lien, et avec quelles autorisations.
{ config, lib, ... }:

let
  cfg = config.services.loquet;
  address = import ./address.nix { inherit lib; };

  portRange = lib.types.submodule {
    options = lib.genAttrs [ "from" "to" ] (
      _:
      lib.mkOption {
        type = lib.types.port;
        description = "Une des deux bornes, comprise dans la plage.";
      }
    );
  };

  ports = lib.genAttrs [ "tcp" "udp" ] (
    protocol:
    lib.mkOption {
      type = lib.types.listOf (
        lib.types.coercedTo lib.types.port (port: {
          from = port;
          to = port;
        }) portRange
      );
      default = [ ];
      example = [
        443
        {
          from = 3000;
          to = 3999;
        }
      ];
      description = "Les ports et plages de ports ${lib.toUpper protocol} autorisés.";
    }
  );

  device.options.addresses = lib.mkOption {
    type = lib.types.nonEmptyListOf address.type;
    example = [ "10.90.0.3" ];
    description = "Les adresses de l'appareil sur le lien du groupe.";
  };

  member.options.devices = lib.mkOption {
    type = lib.types.attrsOf (lib.types.submodule device);
    default = { };
    description = "Les appareils du membre. Tous ont ses autorisations.";
  };

  group =
    { config, ... }:
    {
      options = {
        link = lib.mkOption {
          type = lib.types.str;
          example = "wg-friends";
          description = "Le nom du lien, parmi `services.loquet.links`, par lequel on joint les membres.";
        };

        members = lib.mkOption {
          type = lib.types.attrsOf (lib.types.submodule member);
          default = { };
          description = "Les membres du groupe.";
        };

        incoming = ports;

        outgoing = lib.mkOption {
          type = lib.types.nullOr (lib.types.submodule { options = ports; });
          default = null;
          description = "Ce que ce PC peut joindre chez les membres. Tout si l'option est absente.";
        };

        addresses = lib.mkOption {
          type = lib.types.listOf address.type;
          internal = true;
          readOnly = true;
          description = "Les adresses de tous les appareils du groupe.";
        };
      };

      config.addresses = lib.unique (
        lib.concatMap (
          member: lib.concatMap (device: device.addresses) (builtins.attrValues member.devices)
        ) (builtins.attrValues config.members)
      );
    };
in
{
  options.services.loquet.groups = lib.mkOption {
    type = lib.types.attrsOf (lib.types.submodule group);
    default = { };
    description = "Les groupes permanents, actifs dès le démarrage. Les autorisations de plusieurs groupes s'additionnent.";
  };

  config = lib.mkIf cfg.enable {
    assertions = lib.concatLists (
      lib.mapAttrsToList (
        name: group:
        let
          ownAddresses = cfg.links.${group.link}.addresses or [ ];
          unreachable = builtins.filter (
            member: !lib.any (own: address.isIPv6 own == address.isIPv6 member) ownAddresses
          ) group.addresses;
        in
        [
          {
            assertion = cfg.links ? ${group.link};
            message = "services.loquet.groups.${name}.link : le lien « ${group.link} » n'existe pas dans services.loquet.links.";
          }
          {
            assertion = !(cfg.links ? ${group.link}) || unreachable == [ ];
            message = ''
              services.loquet.groups.${name} : ${lib.concatStringsSep ", " unreachable} est injoignable par le lien
              « ${group.link} ». Ce PC doit y avoir une adresse de la même famille, IPv4 ou IPv6.
            '';
          }
        ]
      ) cfg.groups
    );
  };
}
