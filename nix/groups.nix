# Les groupes permanents : qui, par quel lien, et avec quelles autorisations. Et les
# services nommés, qui servent à tous les groupes.
{ config, lib, ... }:

let
  cfg = config.services.loquet;
  address = import ./address.nix { inherit lib; };
  relayKeys = import ./relay-keys.nix { inherit lib; };

  bounds = lib.genAttrs [ "from" "to" ] (
    _:
    lib.mkOption {
      type = lib.types.port;
      description = "Une des deux bornes, comprise dans la plage.";
    }
  );

  orSinglePort = lib.types.coercedTo lib.types.port (port: {
    from = port;
    to = port;
  });

  portRange = lib.types.submodule {
    options = bounds // {
      except = lib.mkOption {
        type = lib.types.listOf (
          lib.types.either lib.types.str (orSinglePort (lib.types.submodule { options = bounds; }))
        );
        default = [ ];
        example = [ "T3 Code" ];
        description = "Les ports, plages ou services à retirer de la plage.";
      };
    };
  };

  ports = lib.genAttrs [ "tcp" "udp" ] (
    protocol:
    lib.mkOption {
      type = lib.types.listOf (orSinglePort portRange);
      default = [ ];
      example = [
        443
        {
          from = 3000;
          to = 3999;
          except = [ "T3 Code" ];
        }
      ];
      description = "Les ports et plages de ports ${lib.toUpper protocol} autorisés.";
    }
  );

  permissions = ports // {
    services = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "Minecraft" ];
      description = "Les services autorisés, par leur nom : ceux de `services.loquet.services` et ceux fournis avec Loquet.";
    };
  };

  service.options = ports // {
    sensitive = lib.mkOption {
      type = lib.types.nullOr lib.types.bool;
      default = null;
      description = ''
        Si ouvrir ce service demande le mot de passe. Sans valeur, le service n'est pas
        sensible, sauf s'il remplace un service sensible fourni avec Loquet.
      '';
    };
  };

  device.options = relayKeys // {
    addresses = lib.mkOption {
      type = lib.types.nonEmptyListOf address.type;
      example = [ "10.90.0.3" ];
      description = "Les adresses de l'appareil sur le lien du groupe.";
    };
  };

  member.options = {
    devices = lib.mkOption {
      type = lib.types.attrsOf (lib.types.submodule device);
      default = { };
      description = "Les appareils du membre. Tous ont ses autorisations.";
    };

    primaryDevice = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "laptop";
      description = ''
        L'appareil auquel mène le nom du membre, comme dans `http://alice:3000`. Inutile s'il
        n'en a qu'un.
      '';
    };

    # Les autorisations de ce seul membre, ajoutées à celles du groupe.
    incoming = permissions;
    outgoing = permissions;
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

        incoming = permissions;

        outgoing = lib.mkOption {
          type = lib.types.nullOr (lib.types.submodule { options = permissions; });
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
  options.services.loquet.services = lib.mkOption {
    type = lib.types.attrsOf (lib.types.submodule service);
    default = { };
    example.Factorio.udp = [ 34197 ];
    description = "Les services ajoutés au catalogue. Un service qui a le nom d'un de ceux fournis avec Loquet le remplace.";
  };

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
