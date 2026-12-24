# L'adresse des serveurs et des relais donnés par leur nom : la suivre quand le réseau change,
# sans programme qui reste en marche. Voir l'ADR 11.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;
  loquetd = lib.getExe' cfg.package "loquetd";
  systemctl = "${config.systemd.package}/bin/systemctl";
  inherit (config.systemd.services.loquetd) path;

  # Atteintes au réveil, une fois la veille finie.
  sleeps = [
    "suspend.target"
    "hibernate.target"
    "hybrid-sleep.target"
    "suspend-then-hibernate.target"
  ];

  sandbox = {
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    NoNewPrivileges = true;
    PrivateDevices = true;
    PrivateTmp = true;
    ProtectControlGroups = true;
    ProtectHome = true;
    ProtectKernelLogs = true;
    ProtectKernelModules = true;
    ProtectKernelTunables = true;
    ProtectSystem = "strict";
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    SystemCallArchitectures = "native";
    SystemCallFilter = [ "@system-service" ];
    UMask = "0077";
  };
in
{
  config = lib.mkIf cfg.enable {
    # Lancé par loquetd, par loquet-network ou au réveil. Il vit quelques secondes.
    systemd.services.loquet-servers = {
      description = "Adresse des serveurs donnés à Loquet par leur nom";
      after = [
        "loquetd.socket"
        "loquet-resolver.socket"
      ];
      requires = [
        "loquetd.socket"
        "loquet-resolver.socket"
      ];
      inherit path;
      startLimitIntervalSec = 0;
      serviceConfig = sandbox // {
        Type = "oneshot";
        ExecStart = "${loquetd} follow-servers ${cfg.configFile} /var/lib/loquet/groups.json";
        TimeoutStartSec = 300;
        # Un nouveau changement le relance.
        SuccessExitStatus = "SIGTERM";

        RuntimeDirectory = "loquetd";
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = true;

        # `wg` demande CAP_NET_ADMIN même pour lire.
        CapabilityBoundingSet = "CAP_NET_ADMIN";
        RestrictAddressFamilies = "AF_UNIX AF_NETLINK";
      };
    };

    # WireGuard ne dit jamais que son serveur est tombé. Une vérification dure quelques
    # millisecondes, et seulement tant qu'un lien donné par un nom est en marche.
    systemd.timers.loquet-servers = {
      description = "Vérification des serveurs donnés à Loquet par leur nom";
      timerConfig = {
        OnActiveSec = "30s";
        OnUnitInactiveSec = "2min";
        AccuracySec = "20s";
      };
    };

    # Un processus par question, sans aucun droit : lui seul lit ce qu'envoie le DNS.
    systemd.sockets.loquet-resolver = {
      description = "Recherche des noms de serveurs pour Loquet";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        # Le même chemin que dans `src/bin/loquetd/servers.rs`.
        ListenStream = "/run/loquet-resolver.sock";
        SocketMode = "0600";
        Accept = true;
        MaxConnections = 8;
        # Chaque connexion d'un lien qui démarre compte.
        TriggerLimitIntervalSec = 0;
      };
    };
    systemd.services."loquet-resolver@" = {
      description = "Recherche d'un nom de serveur pour Loquet";
      serviceConfig = sandbox // {
        ExecStart = "${loquetd} resolve-name";
        StandardInput = "socket";
        StandardOutput = "socket";
        StandardError = "journal";
        # Un DNS muet.
        RuntimeMaxSec = 15;
        DynamicUser = true;
        CapabilityBoundingSet = "";
        # Il ne connaît ni les liens, ni les membres.
        InaccessiblePaths = [
          "-/run/loquet"
          "-/run/loquetd"
          "-/var/lib/loquet"
        ];
        RestrictAddressFamilies = "AF_UNIX AF_INET AF_INET6 AF_NETLINK";
        ProtectProc = "invisible";
      };
    };

    # Au réveil, le noyau n'a parfois rien vu changer.
    systemd.services.loquet-servers-resume = {
      description = "Serveurs à vérifier au réveil, pour Loquet";
      after = sleeps;
      wantedBy = sleeps;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = [
          # Le même fichier que dans `src/bin/loquetd/servers.rs`.
          "-${lib.getExe' pkgs.coreutils "touch"} /run/loquetd/servers-changed"
          "${systemctl} restart --no-block loquet-servers.service"
        ];
      };
    };
  };
}
