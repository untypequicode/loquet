{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;

  toPorts = lib.mapAttrs (
    _:
    map (
      port:
      if lib.isInt port then
        {
          from = port;
          to = port;
        }
      else
        port
    )
  );

  # Les groupes au format de `src/protocol.rs`.
  groupsFile = pkgs.writeText "loquet-groups.json" (
    builtins.toJSON (
      lib.mapAttrsToList (name: group: {
        inherit name;
        permanent = true;
        members = lib.mapAttrsToList (name: member: {
          inherit name;
          devices = lib.mapAttrsToList (name: device: {
            inherit name;
            inherit (device) addresses;
          }) member.devices;
        }) group.members;
        incoming.only = toPorts group.incoming;
        outgoing = if group.outgoing == null then "all" else { only = toPorts group.outgoing; };
      }) cfg.groups
    )
  );
in
{
  imports = [
    ./filter.nix
    ./groups.nix
    ./links.nix
  ];

  options.services.loquet = {
    enable = lib.mkEnableOption "Loquet, qui décide des accès par les liens privés";

    package = lib.mkOption {
      type = lib.types.package;
      description = "Le paquet Loquet à utiliser.";
    };

    users = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "micky" ];
      description = "Les comptes autorisés à utiliser la commande `loquet`. Les autres sont refusés, sauf root.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    users.groups.loquet.members = cfg.users;

    systemd.sockets.loquetd = {
      description = "Socket de Loquet";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/loquet/loquetd.sock";
        SocketGroup = "loquet";
        SocketMode = "0660";
      };
    };

    systemd.services.loquetd = {
      description = "Service de Loquet";
      serviceConfig = {
        ExecStart = "${lib.getExe' cfg.package "loquetd"} ${groupsFile}";

        # Le strict nécessaire. À élargir quand loquetd gérera le pare-feu.
        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateNetwork = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = "AF_UNIX";
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
        UMask = "0077";
      };
    };
  };
}
