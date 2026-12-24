# Le tunnel complet : tout Internet par un lien, à la demande (`loquet vpn on`). Et le
# démarrage d'un lien loin d'un réseau connu.
#
# loquetd règle les routes et le pare-feu, qui tiennent ensuite sans lui. Le service d'ici
# ne tourne que pendant un tunnel : il tient le DNS, et voit si le serveur répond encore.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;
  address = import ./address.nix { inherit lib; };
  loquetd = lib.getExe' cfg.package "loquetd";
  inherit (config.networking) resolvconf;

  # Atteintes au réveil, une fois la veille finie.
  sleeps = [
    "suspend.target"
    "hibernate.target"
    "hybrid-sleep.target"
    "suspend-then-hibernate.target"
  ];

  # Le même fichier que dans `src/bin/loquetd/tunnel.rs`.
  restoreBarrier = pkgs.writeShellScript "loquet-barrier" ''
    if [ -e /run/loquetd/barrier.nft ]; then
      ${lib.getExe pkgs.nftables} -f /run/loquetd/barrier.nft
    fi
  '';

  away = lib.filterAttrs (_: link: link.startAwayFrom != null) cfg.links;
in
{
  options.services.loquet = {
    # En plus de ce que `links.nix` dit d'un lien.
    links = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule (
          { config, ... }:
          {
            options = {
              fullTunnel = {
                allow = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                  description = ''
                    Si `loquet vpn on` peut faire passer tout Internet par ce lien. Son serveur
                    doit l'accepter.
                  '';
                };

                dns = lib.mkOption {
                  type = lib.types.listOf address.type;
                  default = [ ];
                  example = [ "192.0.2.53" ];
                  description = ''
                    Les serveurs DNS à utiliser pendant le tunnel. Sans eux, ce PC garde les
                    siens, joints par le tunnel : celui d'une box peut alors ne plus répondre.
                  '';
                };

                allowLan = lib.mkOption {
                  type = lib.types.bool;
                  default = true;
                  description = ''
                    Si le réseau local, comme une imprimante ou un NAS, reste joignable pendant le
                    tunnel. Seulement celui où ce PC est branché, sauf son serveur DNS. Ailleurs,
                    un réseau aux mêmes adresses que chez toi passe alors avant le tien : mets
                    `false`, ou déclare tes machines comme membres du lien.
                  '';
                };

                onFailure = lib.mkOption {
                  type = lib.types.enum [
                    "block"
                    "direct"
                  ];
                  default = "block";
                  description = ''
                    Quand le tunnel tombe, bloquer Internet (`block`) ou le laisser passer à côté du
                    tunnel jusqu'à son retour (`direct`).
                  '';
                };
              };

              startAwayFrom = lib.mkOption {
                default = null;
                example = {
                  gateway = "192.168.1.254";
                  mac = "00:00:5e:00:53:01";
                };
                description = ''
                  Un réseau connu. Loquet démarre ce lien partout ailleurs, et l'arrête au retour.
                  Beaucoup de box ont la même adresse : c'est aussi à son adresse MAC que la
                  passerelle est reconnue. Remplace `autoStart`.
                '';
                type = lib.types.nullOr (
                  lib.types.submodule {
                    options = {
                      gateway = lib.mkOption {
                        type = address.type;
                        description = "L'adresse de la passerelle de ce réseau, comme l'affiche `ip route`.";
                      };
                      mac = lib.mkOption {
                        type = lib.types.strMatching "([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}";
                        description = "Son adresse MAC, comme l'affiche `ip neigh`.";
                      };
                    };
                  }
                );
              };
            };

            config = lib.mkIf (config.startAwayFrom != null) { autoStart = lib.mkDefault false; };
          }
        )
      );
    };

    dnsManager = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      internal = true;
      readOnly = true;
      default =
        if config.services.resolved.enable then
          "resolved"
        else if resolvconf.enable then
          "resolvconf"
        else
          null;
      description = "Le programme qui tient le DNS de ce PC.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      lib.mapAttrsToList (name: link: {
        assertion = !(link.fullTunnel.allow && link.server.relay);
        message = ''
          services.loquet.links.${name} : un relais ne transmet que d'un PC à l'autre. Retire
          fullTunnel.allow = true : ce lien ne peut pas servir de tunnel complet.
        '';
      }) cfg.links
      ++ lib.mapAttrsToList (name: link: {
        assertion = !link.autoStart;
        message = ''
          services.loquet.links.${name} : startAwayFrom décide seul quand ce lien démarre. Retire
          autoStart = true.
        '';
      }) away;

    # Un filtrage strict du chemin de retour doit tenir compte de la marque du trafic
    # chiffré : sinon, il refuserait les réponses du serveur du tunnel.
    boot.kernel.sysctl."net.ipv4.conf.all.src_valid_mark" = lib.mkDefault 1;

    # Démarré et arrêté par loquetd : un tunnel ne revient pas après un redémarrage.
    systemd.services.loquet-full-tunnel = {
      description = "Suivi du tunnel complet de Loquet";
      after = [ "loquetd.socket" ];
      startLimitIntervalSec = 0;
      path = [
        pkgs.wireguard-tools
      ]
      ++ lib.optional (cfg.dnsManager == "resolvconf") resolvconf.package;
      serviceConfig = {
        # Prêt une fois le DNS réglé.
        Type = "notify";
        ExecStart = "${loquetd} watch-tunnel ${cfg.configFile} /var/lib/loquet/groups.json";
        ExecStopPost = "${loquetd} restore-dns ${cfg.configFile}";
        Restart = "on-failure";
        RestartSec = 2;
        # systemd-resolved peut ne plus répondre.
        TimeoutStopSec = 5;

        RuntimeDirectory = "loquetd";
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = true;

        # `wg` demande CAP_NET_ADMIN même pour lire.
        CapabilityBoundingSet = "CAP_NET_ADMIN";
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
        # `resolvconf` écrit dans /etc et dans /run.
        ProtectSystem = if cfg.dnsManager == "resolvconf" then true else "strict";
        RestrictAddressFamilies = "AF_UNIX AF_NETLINK";
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
        # Tout le monde doit pouvoir lire /etc/resolv.conf.
        UMask = "0022";
      };
    };

    # Le blocage a sa propre table, que le pare-feu ne touche pas. Sauf s'il est réglé pour
    # tout vider à chaque chargement, comme sur les plus vieilles configurations.
    systemd.services.nftables.serviceConfig = lib.mkIf config.networking.nftables.flushRuleset {
      ExecStartPost = [ "-${restoreBarrier}" ];
      ExecReload = lib.mkAfter [ "-${restoreBarrier}" ];
      ExecStopPost = [ "-${restoreBarrier}" ];
    };

    # Ne fait rien, et ne s'arrête que si Loquet s'en va : sans lui, rien ne pourrait plus
    # rendre Internet. Une mise à jour ou une autre configuration n'y touche pas.
    systemd.services.loquet-full-tunnel-removal = {
      description = "Fin du tunnel complet si Loquet est retiré";
      wantedBy = [ "multi-user.target" ];
      # Arrêté avant loquetd, à qui il parle.
      after = [
        "loquetd.socket"
        "loquetd.service"
        "nftables.service"
      ];
      restartIfChanged = false;
      path = [
        pkgs.iproute2
        pkgs.nftables
        pkgs.wireguard-tools
      ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${lib.getExe' pkgs.coreutils "true"}";
        ExecStop = "${loquetd} forget-tunnel /etc/${cfg.configPath} /var/lib/loquet/groups.json";
      };
    };

    # Le réseau connu se reconnaît là où Loquet suit déjà les changements de réseau.
    systemd.services.loquet-network = {
      path = [ pkgs.nftables ];
      serviceConfig = {
        RuntimeDirectory = "loquetd";
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = true;
      };
    }
    // lib.optionalAttrs (away != { }) {
      # Le pare-feu a arrêté ces liens avec lui.
      wantedBy = [ "nftables.service" ];
    };

    # Au réveil, ce PC peut être ailleurs sans que le noyau n'ait rien vu changer.
    systemd.services.loquet-resume = lib.mkIf (away != { }) {
      description = "Réseau à reconnaître au réveil, pour Loquet";
      after = sleeps;
      wantedBy = sleeps;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${config.systemd.package}/bin/systemctl start --no-block loquet-network.service";
      };
    };
  };
}
