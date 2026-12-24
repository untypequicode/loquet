# Les liens importés avec `loquet import` : leur config NixOS ne les connaît pas. Un
# préfixe leur est réservé, et `filter.nix` en bloque d'avance toutes les interfaces.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;

  # Le même que dans `src/wireguard.rs`.
  prefix = "lq-";

  # Un motif de trustedInterfaces qui couvre au moins un lien importé.
  overlaps =
    pattern:
    lib.hasPrefix prefix pattern
    || (lib.hasSuffix "*" pattern && lib.hasPrefix (lib.removeSuffix "*" pattern) prefix);
in
{
  options.services.loquet.importedLinks = lib.mkOption {
    type = lib.types.str;
    internal = true;
    readOnly = true;
    default = "${prefix}*";
    description = "Le motif nftables des interfaces des liens importés.";
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !lib.any overlaps config.networking.firewall.trustedInterfaces;
        message = ''
          Les interfaces ${prefix}* sont celles de « loquet import » (services.loquet) et ne
          peuvent pas être dans networking.firewall.trustedInterfaces. Retire-les : Loquet décide seul
          de ce qui y passe.
        '';
      }
      {
        assertion = !lib.any (lib.hasPrefix prefix) (builtins.attrNames cfg.links);
        message = ''
          services.loquet.links : un nom qui commence par « ${prefix} » est réservé aux liens importés
          avec « loquet import ». Choisis-en un autre.
        '';
      }
    ];

    boot.kernelModules = [ "wireguard" ];

    # Démarré et arrêté par loquetd : aucun groupe limité n'est ouvert au démarrage.
    systemd.services."loquet-imported-link@" = {
      description = "Lien WireGuard importé %i de Loquet";

      # Jamais de lien sans filtrage : si nftables s'arrête, le lien tombe. Quand il
      # revient, loquet-refresh relance ce qui sert encore.
      bindsTo = [ "nftables.service" ];
      after = [
        "nftables.service"
        "loquet-resolver.socket"
        # Pour la même raison que les liens de NixOS.
        "network.target"
      ];

      # Le DNS, et la suite s'il change (`servers.nix`).
      wants = [
        "loquet-resolver.socket"
        "loquet-servers.timer"
      ];

      # Le réseau ou le DNS du serveur peuvent manquer un moment.
      startLimitIntervalSec = 0;

      path = [
        pkgs.iproute2
        pkgs.nftables
        pkgs.wireguard-tools
      ];

      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        Restart = "on-failure";
        RestartSec = 5;
        ExecStart = "${lib.getExe' cfg.package "loquetd"} up /etc/${cfg.configPath} /var/lib/loquet/groups.json %i";
        # Aussi après un démarrage raté. L'interface peut alors ne pas exister.
        ExecStopPost = "-${lib.getExe' pkgs.iproute2 "ip"} link delete dev %i";
        LoadCredentialEncrypted = "wireguard:/var/lib/loquet/links/%i.cred";

        CapabilityBoundingSet = "CAP_NET_ADMIN";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        RestrictNamespaces = true;
        SystemCallArchitectures = "native";
        UMask = "0077";
      };
    };

    systemd.services.loquetd.serviceConfig = {
      # La clé de cette machine, à créer une seule fois, hors du bac à sable de loquetd.
      # Un échec n'empêche que les imports.
      ExecStartPre = "-+${lib.getExe' config.systemd.package "systemd-creds"} setup";
    };

    # Le noyau ferme seul une ouverture expirée. Reste à arrêter le lien qui ne sert
    # plus : loquetd règle une minuterie de ce nom sur la prochaine échéance.
    systemd.services.loquet-expiry = {
      description = "Arrêt des liens de Loquet qui ne servent plus";
      after = [ "loquetd.socket" ];
      requires = [ "loquetd.socket" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe' cfg.package "loquetd"} refresh";
      };
    };
  };
}
