# La page des membres : chacun voit dans son navigateur ce que ce PC lui ouvre. Voir l'ADR 14.
{ config, lib, ... }:

let
  cfg = config.services.loquet;
  page = cfg.memberPage;
  # Le même que dans `src/bin/loquetd/member_page.rs`.
  account = "loquet-member-page";
in
{
  options.services.loquet.memberPage = {
    enable = lib.mkEnableOption ''
      une page web où chaque membre voit ce que ce PC lui ouvre et le temps qui reste. Elle n'est
      joignable que par un membre à qui quelque chose est ouvert
    '';
    port = lib.mkOption {
      type = lib.types.addCheck lib.types.port (port: port != 0 && (port < 8000 || port > 8999));
      default = 7070;
      description = "Son port TCP. Ceux des partages, de 8000 à 8999, sont exclus.";
    };
  };

  config = lib.mkIf (cfg.enable && page.enable) {
    users.users.${account} = {
      isSystemUser = true;
      group = account;
    };
    users.groups.${account} = { };

    # À toutes les adresses, car celles des liens vont et viennent. Le pare-feu de Loquet n'y
    # laisse entrer que des membres, et loquetd ne répond que pour l'un d'eux.
    systemd.sockets.loquet-member-page = {
      description = "Page des membres de Loquet";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = page.port;
        Accept = true;
        MaxConnections = 32;
        MaxConnectionsPerSource = 4;
        # Une seconde de trop ne doit pas arrêter le socket pour de bon.
        TriggerLimitIntervalSec = 0;
      };
    };

    systemd.services."loquet-member-page@" = {
      description = "Page des membres de Loquet";
      after = [ "loquetd.socket" ];
      requires = [ "loquetd.socket" ];
      # Une connexion coupée n'est pas une panne.
      unitConfig.CollectMode = "inactive-or-failed";
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} member-page";
        StandardInput = "socket";
        StandardOutput = "null";
        StandardError = "journal";
        RuntimeMaxSec = 60;

        # Son groupe en plus ouvre le socket de loquetd, qui ne lui répond que pour cela.
        User = account;
        Group = account;
        SupplementaryGroups = [ "loquet" ];
        CapabilityBoundingSet = "";
        InaccessiblePaths = [
          "-/run/loquetd"
          "-/var/lib/loquet"
        ];
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        MemoryMax = "32M";
        NoNewPrivileges = true;
        # Elle répond sur la connexion reçue, et n'en ouvre aucune.
        PrivateNetwork = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProcSubset = "pid";
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RestrictAddressFamilies = "AF_UNIX";
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
          "~@resources"
        ];
        TasksMax = 8;
        UMask = "0077";
      };
    };
  };
}
