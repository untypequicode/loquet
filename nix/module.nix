{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;

  # Pour loquetd, au format de `src/bin/loquetd/declared.rs`.
  configFile = pkgs.writeText "loquet-config.json" (
    builtins.toJSON {
      links = lib.mapAttrs (_: link: {
        inherit (link) addresses;
        public_key = link.server.publicKey;
        inherit (link.server) endpoint;
        listen_port = link.listenPort;
        auto_start = link.autoStart;
        full_tunnel = {
          inherit (link.fullTunnel) allow dns;
          allow_lan = link.fullTunnel.allowLan;
          on_failure = link.fullTunnel.onFailure;
        };
        start_away_from = link.startAwayFrom;
        # Absent si tout ce qui passe par le lien a la clé du serveur.
        peers =
          if link.server.relay then
            map (peer: {
              inherit (peer) addresses;
              public_key = peer.publicKey;
            }) link.peers
          else
            null;
      }) cfg.links;
      own_devices = lib.mapAttrsToList (name: device: {
        inherit name;
        inherit (device) link addresses;
      }) cfg.ownDevices;
      chains = lib.mapAttrs (
        name: _: "group_${builtins.substring 0 16 (builtins.hashString "sha256" name)}"
      ) cfg.groups;
      groups = lib.mapAttrsToList (name: group: {
        inherit (group) link incoming outgoing;
        inherit name;
        members = lib.mapAttrsToList (name: member: {
          inherit name;
          inherit (member) incoming outgoing;
          devices = lib.mapAttrsToList (name: device: {
            inherit name;
            inherit (device) addresses;
          }) member.devices;
        }) group.members;
      }) cfg.groups;
      tailscale =
        if config.services.tailscale.enable then config.services.tailscale.interfaceName else null;
      hosts = pkgs.concatText "hosts" config.networking.hostFiles;
      primaries = cfg.primaryDevices;
      inherit (cfg) services;
      dns_manager = cfg.dnsManager;
      member_page = if cfg.memberPage.enable then cfg.memberPage.port else null;
    }
  );
in
{
  imports = [
    ./filter.nix
    ./full-tunnel.nix
    ./groups.nix
    ./imports.nix
    ./links.nix
    ./member-page.nix
    ./names.nix
    ./tailscale.nix
    ./network.nix
    ./notification.nix
    ./own-devices.nix
    ./relays.nix
    ./servers.nix
    ./tray.nix
  ];

  options.services.loquet = {
    enable = lib.mkEnableOption "Loquet, qui décide des accès par les liens privés";

    package = lib.mkOption {
      type = lib.types.package;
      description = "Le paquet Loquet à utiliser.";
    };

    configFile = lib.mkOption {
      type = lib.types.package;
      internal = true;
      readOnly = true;
      default = configFile;
      description = "Ce que loquetd doit savoir de cette configuration.";
    };

    configPath = lib.mkOption {
      type = lib.types.str;
      internal = true;
      readOnly = true;
      default = "loquet/config.json";
      description = "Le même fichier dans `/etc`, pour les services qu'un changement ne doit pas relancer.";
    };

    users = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "alice" ];
      description = "Les comptes autorisés à utiliser la commande `loquet`. Les autres sont refusés, sauf root.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];
    environment.etc.${cfg.configPath}.source = configFile;

    users.groups.loquet.members = cfg.users;

    # Le mot de passe demandé pour ajouter un membre ou ouvrir un accès sensible.
    security.polkit.enable = true;

    systemd.sockets.loquetd = {
      description = "Socket de Loquet";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/loquet/loquetd.sock";
        SocketGroup = "loquet";
        SocketMode = "0660";
        # L'icône de la barre voit ainsi l'arrêt sans rien demander.
        RemoveOnStop = true;
      };
    };

    systemd.services.loquetd = {
      description = "Service de Loquet";
      path = [
        config.security.polkit.package
        pkgs.iproute2
        pkgs.nftables
        pkgs.wireguard-tools
      ];
      serviceConfig = {
        ExecStart = "${lib.getExe' cfg.package "loquetd"} ${configFile} /var/lib/loquet/groups.json";
        # Les groupes limités.
        StateDirectory = "loquet";
        StateDirectoryMode = "0700";

        # Les ouvertures : elles survivent à l'arrêt du service, pas au redémarrage.
        RuntimeDirectory = "loquetd";
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = true;

        # Le strict nécessaire pour régler le pare-feu et les liens.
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

    # Une ouverture est mesurée depuis le démarrage, mais le noyau compare l'heure.
    # On refait le calcul quand elle est réglée, et quand la configuration ou le
    # pare-feu change.
    systemd.services.loquet-refresh = {
      description = "Mise à jour des ouvertures de Loquet";
      after = [
        "loquetd.socket"
        "nftables.service"
      ];
      requires = [ "loquetd.socket" ];
      wantedBy = [
        "multi-user.target"
        "nftables.service"
      ];
      # Des ouvertures à refaire, ou un pare-feu qui attend de savoir s'il y a une
      # coupure d'urgence, comme après l'installation de Loquet.
      unitConfig.ConditionPathExists = [
        "|/run/loquetd/openings.json"
        "|!/run/loquetd/groups.nft"
      ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe' cfg.package "loquetd"} refresh";
      };
    };
    systemd.timers.loquet-refresh = {
      description = "Heure réglée, à prendre en compte par Loquet";
      wantedBy = [ "timers.target" ];
      timerConfig.OnClockChange = true;
    };
  };
}
