# Les noms simples des membres et de leurs appareils : `/etc/hosts` mène à un fichier que
# loquetd réécrit, avec les hôtes déclarés dans NixOS d'abord. Voir l'ADR 5.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;
  # À part de /var/lib/loquet, que seul root peut lire.
  directory = "/var/lib/loquet-names";

  # Un membre peut être dans plusieurs groupes.
  members = lib.concatLists (
    lib.mapAttrsToList (
      group:
      { members, ... }:
      lib.mapAttrsToList (name: member: member // { inherit group name; }) members
    ) cfg.groups
  );
  choices = lib.mapAttrs (_: map (member: member.primaryDevice)) (
    lib.groupBy (member: member.name) (builtins.filter (member: member.primaryDevice != null) members)
  );
in
{
  options.services.loquet.primaryDevices = lib.mkOption {
    type = lib.types.attrsOf lib.types.str;
    internal = true;
    readOnly = true;
    default = lib.mapAttrs (_: builtins.head) choices;
    description = "L'appareil principal choisi pour chaque membre.";
  };

  config = lib.mkIf cfg.enable {
    assertions =
      map (member: {
        assertion = member.primaryDevice == null || member.devices ? ${member.primaryDevice};
        message = ''
          services.loquet.groups.${member.group}.members.${member.name}.primaryDevice :
          « ${toString member.primaryDevice} » n'est pas un des appareils déclarés au même endroit.
        '';
      }) members
      ++ lib.mapAttrsToList (name: devices: {
        assertion = builtins.length (lib.unique devices) == 1;
        message = ''
          services.loquet.groups : le membre « ${name} » a plusieurs primaryDevice différents
          (${lib.concatStringsSep ", " (lib.unique devices)}). Son nom ne mène qu'à un appareil.
        '';
      }) choices;

    environment.etc.hosts.source = lib.mkForce "${directory}/hosts";

    systemd.services.loquetd = {
      # Un ancien fichier ne doit pas remplacer celui que loquetd vient d'écrire.
      after = [ "loquet-hosts.service" ];
      wants = [ "loquet-hosts.service" ];
      # Le tiret : sans ce dossier, il manque des noms, mais loquetd peut encore fermer.
      serviceConfig.ReadWritePaths = [ "-${directory}" ];
    };

    # Au démarrage, et quand la configuration change.
    systemd.services.loquet-hosts = {
      description = "Hôtes de NixOS et noms simples de Loquet";
      wantedBy = [ "multi-user.target" ];
      wants = [ "nss-lookup.target" ];
      before = [ "nss-lookup.target" ];
      path = [
        pkgs.iproute2
        pkgs.wireguard-tools
      ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${lib.getExe' cfg.package "loquetd"} write-hosts ${cfg.configFile} /var/lib/loquet/groups.json";
        StateDirectory = "loquet-names";
        StateDirectoryMode = "0755";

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
