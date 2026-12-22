{ config, lib, ... }:

let
  cfg = config.services.loquet;
in
{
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
        ExecStart = lib.getExe' cfg.package "loquetd";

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
