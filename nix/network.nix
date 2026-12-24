# Suivre les changements de réseau : l'adresse d'un membre peut devenir celle de la
# box ou de ce PC, et ne plus l'être ensuite.
#
# C'est systemd qui garde le socket ouvert sur les messages du noyau, quel que soit le
# programme qui gère le réseau. Rien ne tourne entre deux changements ; pour chacun, un
# processus vit une à cinq secondes, et ne réveille loquetd que si le réseau a changé.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;
in
{
  config = lib.mkIf cfg.enable {
    systemd.sockets.loquet-network = {
      description = "Changements de réseau suivis par Loquet";
      wantedBy = [ "sockets.target" ];
      # RTMGRP_IPV4_IFADDR, IPV4_ROUTE, IPV6_IFADDR et IPV6_ROUTE, dans rtnetlink(7). Puis
      # IPV4_RULE et IPV6_RULE : systemd-networkd peut retirer les règles des autres.
      socketConfig.ListenNetlink = "route ${toString (16 + 64 + 256 + 1024 + 128 + 262144)}";
    };

    systemd.services.loquet-network = {
      description = "Mise à jour des liens de Loquet après un changement de réseau";
      after = [ "loquetd.socket" ];
      path = [
        pkgs.iproute2
        pkgs.wireguard-tools
      ];
      # Un réseau instable ne doit pas arrêter le suivi.
      startLimitIntervalSec = 0;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe' cfg.package "loquetd"} network-changed ${cfg.configFile} /var/lib/loquet/groups.json";
        Restart = "on-failure";
        RestartSec = 10;

        # `wg` demande CAP_NET_ADMIN même pour lire.
        CapabilityBoundingSet = "CAP_NET_ADMIN";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = "AF_UNIX AF_NETLINK";
        RestrictNamespaces = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
        UMask = "0077";
      };
    };
  };
}
