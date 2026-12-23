# Mes PC : les appareils du compte Tailscale entrent. Ceux d'autres comptes n'entrent que
# par les groupes de leur membre, comme par WireGuard. Tout le reste est bloqué.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;
  inherit (config.services) tailscale;
  interface = tailscale.interfaceName;
  inherit (import ./interface.nix { inherit lib; }) covers;

  loquetd = lib.getExe' cfg.package "loquetd";
in
{
  config = lib.mkIf (cfg.enable && tailscale.enable) {
    assertions = [
      {
        assertion =
          !lib.any (pattern: covers pattern interface) config.networking.firewall.trustedInterfaces;
        message = ''
          L'interface ${interface} est filtrée par Loquet (services.loquet.enable) et ne peut pas être
          dans networking.firewall.trustedInterfaces. Retire-la : Mes PC y est déjà ouvert.
        '';
      }
      {
        assertion = interface != "userspace-networking";
        message = ''
          services.loquet ne peut pas filtrer Tailscale sans interface réseau. Retire
          services.tailscale.interfaceName = "userspace-networking".
        '';
      }
    ];

    warnings =
      lib.optional
        (builtins.elem tailscale.useRoutingFeatures [
          "server"
          "both"
        ])
        ''
          services.loquet bloque le trafic que ce PC transmettrait pour Tailscale : il ne peut servir
          ni de passage vers son réseau local, ni de nœud de sortie, même pour Mes PC.
        '';

    networking.nftables.tables.loquet.content = ''
      chain own_devices_in {
      }
      chain own_devices_out {
      }
      chain own_devices_forward {
      }
      include "/run/loquetd/own-devices.nf[t]"

      # Le DNS de Tailscale : tailscaled y répond sur ce PC, rien ne va sur le réseau.
      chain tailscale_in {
        jump own_devices_in
        ct direction reply ip saddr 100.100.100.100 meta l4proto { tcp, udp } th sport 53 accept
        ct direction reply ip6 saddr fd7a:115c:a1e0::53 meta l4proto { tcp, udp } th sport 53 accept
      }
      chain tailscale_out {
        jump own_devices_out
        ip daddr 100.100.100.100 meta l4proto { tcp, udp } th dport 53 accept
        ip6 daddr fd7a:115c:a1e0::53 meta l4proto { tcp, udp } th dport 53 accept
      }
      chain tailscale_forward {
        jump own_devices_forward
      }
    '';

    systemd.services = {
      # Le tiret : sans la dernière liste, le pare-feu bloque Mes PC et se charge quand même.
      nftables.serviceConfig = {
        ExecStartPre = [ "-${loquetd} restore-own-devices" ];
        # Un rechargement a pu lire la liste juste avant qu'elle change.
        ExecReload = lib.mkAfter [
          "-${config.systemd.package}/bin/systemctl try-restart --no-block loquet-own-devices.service"
        ];
      };

      # Jamais de Tailscale sans filtrage, comme les liens WireGuard.
      tailscaled = {
        bindsTo = [ "nftables.service" ];
        after = [ "nftables.service" ];
        wantedBy = [ "nftables.service" ];
        # Un rechargement raté de nftables garde l'ancien filtrage, qui peut ne pas
        # connaître cette interface.
        serviceConfig.ExecStartPre = [
          ''${lib.getExe pkgs.nftables} get element inet loquet links "{ \"${interface}\" }"''
        ];
      };

      # Il attend que tailscaled annonce un changement, sans rien relire entre-temps.
      loquet-own-devices = {
        description = "Suivi des appareils Tailscale pour Loquet";
        bindsTo = [ "tailscaled.service" ];
        after = [
          "tailscaled.service"
          "loquetd.socket"
        ];
        wantedBy = [ "tailscaled.service" ];
        startLimitIntervalSec = 0;
        path = [ pkgs.nftables ];
        serviceConfig = {
          ExecStart = "${loquetd} follow-own-devices";
          # Les appareils des membres, au contraire de Mes PC, sont bloqués sans nouvelles
          # de tailscaled.
          ExecStopPost = "${loquetd} withdraw-shared-devices";
          Restart = "always";
          RestartSec = 5;

          StateDirectory = "loquet";
          StateDirectoryMode = "0700";
          RuntimeDirectory = "loquetd";
          RuntimeDirectoryMode = "0700";
          RuntimeDirectoryPreserve = true;
          # Le même chemin que dans `src/protocol.rs`.
          ReadWritePaths = [ "-/run/loquet/openings-changed" ];

          CapabilityBoundingSet = "CAP_NET_ADMIN";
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
          ProtectSystem = "strict";
          RestrictAddressFamilies = "AF_UNIX AF_NETLINK";
          RestrictNamespaces = true;
          RestrictRealtime = true;
          RestrictSUIDSGID = true;
          SystemCallArchitectures = "native";
          SystemCallFilter = [ "@system-service" ];
          UMask = "0077";
        };
      };
    };
  };
}
