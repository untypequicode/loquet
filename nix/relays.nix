# Les relais rejoints avec `loquet relay join`. Tant qu'une invitation attend, ou qu'un membre
# retiré l'est encore sur le relais, un petit service lui parle, puis s'arrête. Voir l'ADR 9.
{ config, lib, ... }:

let
  cfg = config.services.loquet;
in
{
  config = lib.mkIf cfg.enable {
    # loquetd garde ce fichier tant qu'il reste quelque chose à demander, même après un
    # redémarrage. Une demande faite pendant l'arrêt du service le relance.
    systemd.paths.loquet-relay-sync = {
      description = "Demandes de Loquet en attente d'un relais";
      wantedBy = [ "multi-user.target" ];
      pathConfig.PathExists = "/var/lib/loquet/relay-pending";
    };

    systemd.services.loquet-relay-sync = {
      description = "Demandes de Loquet aux relais";
      after = [
        "loquetd.socket"
        "nftables.service"
      ];
      requires = [ "loquetd.socket" ];
      startLimitIntervalSec = 0;
      serviceConfig = {
        ExecStart = "${lib.getExe' cfg.package "loquetd"} sync-relays";
        Restart = "on-failure";
        RestartSec = 5;

        # Le seul programme de Loquet qui parle au réseau. Il reste root, car le pare-feu ne
        # laisse que lui joindre le relais, mais sans aucun droit.
        CapabilityBoundingSet = "";
        InaccessiblePaths = [
          "-/run/loquetd"
          "-/var/lib/loquet/links"
          "-/var/lib/loquet/groups.json"
        ];
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RestrictAddressFamilies = "AF_UNIX AF_INET";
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
