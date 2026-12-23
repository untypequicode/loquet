# Les liens WireGuard déclarés dans NixOS : une interface par lien, qui ne mène
# qu'aux adresses des membres.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;
  address = import ./address.nix { inherit lib; };

  # `externalPath` refuse un chemin du Nix store, que tout le monde peut lire.
  secretFile = lib.types.externalPath;
  publicKey = lib.types.strMatching "[A-Za-z0-9+/]{43}=";

  memberAddresses =
    linkName:
    lib.unique (
      lib.concatMap (group: group.addresses) (
        builtins.filter (group: group.link == linkName) (builtins.attrValues cfg.groups)
      )
    );

  # Un joker de nftables (`wg*`) couvre aussi l'interface.
  covers =
    pattern: name:
    if lib.hasSuffix "*" pattern then
      lib.hasPrefix (lib.removeSuffix "*" pattern) name
    else
      pattern == name;

  linkService =
    name: link:
    let
      hasPresharedKey = link.server.presharedKeyFile != null;
    in
    {
      description = "Lien WireGuard ${name} de Loquet";

      # Jamais de lien sans filtrage : si nftables échoue ou s'arrête, le lien
      # tombe ; quand nftables revient, le lien aussi.
      bindsTo = [ "nftables.service" ];
      after = [
        "nftables.service"
        # Une passerelle déclarée sans interface serait cherchée dans le lien s'il
        # avait déjà la route d'un membre à la même adresse.
        "network.target"
      ];
      wantedBy = [
        "multi-user.target"
        "nftables.service"
      ];

      # Le fichier de la clé ou le DNS du serveur peuvent manquer au démarrage.
      startLimitIntervalSec = 0;
      environment.WG_ENDPOINT_RESOLUTION_RETRIES = "1";

      path = [
        pkgs.iproute2
        pkgs.nftables
        pkgs.wireguard-tools
      ];

      script = ''
        # Un rechargement raté de nftables garde l'ancien filtrage, qui peut ne
        # pas connaître ce lien.
        nft get element inet loquet links '{ "${name}" }' > /dev/null

        # `wg` affiche une clé mal formée dans son erreur : on la vérifie avant,
        # sans rien montrer.
        for key in private-key ${lib.optionalString hasPresharedKey "preshared-key"}; do
          if ! wg pubkey < "$CREDENTIALS_DIRECTORY/$key" > /dev/null 2>&1; then
            echo "$key: not a valid WireGuard key" >&2
            exit 1
          fi
        done

        ip link add dev ${name} type wireguard
        trap 'ip link delete dev ${name}' EXIT

        wg set ${name} \
          private-key "$CREDENTIALS_DIRECTORY/private-key" \
          peer ${link.server.publicKey} \
          ${lib.optionalString hasPresharedKey ''preshared-key "$CREDENTIALS_DIRECTORY/preshared-key"''} \
          endpoint ${lib.escapeShellArg link.server.endpoint} \
          persistent-keepalive 25
        ${lib.concatMapStrings (own: ''
          ip address add ${address.toHostPrefix own} dev ${name}
        '') link.addresses}
        ip link set dev ${name} ${lib.optionalString (link.mtu != null) "mtu ${toString link.mtu}"} up

        # Les membres des groupes permanents, et ce que loquetd a ouvert, sauf les
        # adresses qui couperaient le réseau. Après le reste : `usable` lit dans le
        # noyau les adresses de ce PC et celle du serveur.
        prefixes=$(
          {
            printf '%s\n' ${lib.escapeShellArgs (memberAddresses name)}
            cat /run/loquetd/links/${name} 2> /dev/null || true
          } | sed 's|/.*||; /^$/d' | sort -u | ${lib.getExe' cfg.package "loquetd"} usable
        )
        wg set ${name} peer ${link.server.publicKey} \
          allowed-ips "$(echo "$prefixes" | paste -sd ,)"
        for prefix in $prefixes; do
          ip route replace "$prefix" dev ${name}
        done
        trap - EXIT
      '';
      preStop = "ip link delete dev ${name}";

      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        Restart = "on-failure";
        RestartSec = 5;
        LoadCredential = [
          "private-key:${link.privateKeyFile}"
        ]
        ++ lib.optional hasPresharedKey "preshared-key:${link.server.presharedKeyFile}";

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
in
{
  options.services.loquet.links = lib.mkOption {
    default = { };
    description = "Les liens WireGuard gérés par Loquet, par nom d'interface.";
    type = lib.types.attrsOf (
      lib.types.submodule {
        options = {
          addresses = lib.mkOption {
            type = lib.types.nonEmptyListOf address.type;
            example = [ "10.90.0.2" ];
            description = "Les adresses de ce PC sur le lien.";
          };

          privateKeyFile = lib.mkOption {
            type = secretFile;
            example = lib.literalExpression "config.age.secrets.wg-friends.path";
            description = "Le fichier secret qui contient la clé privée, hors du Nix store.";
          };

          mtu = lib.mkOption {
            type = lib.types.nullOr (lib.types.ints.between 1280 65535);
            default = null;
            description = "Le MTU du lien. Par défaut, celui choisi par le noyau.";
          };

          server = {
            publicKey = lib.mkOption {
              type = publicKey;
              description = "La clé publique du serveur WireGuard.";
            };

            endpoint = lib.mkOption {
              type = lib.types.str;
              example = "vpn.example.org:51820";
              description = "L'adresse et le port du serveur WireGuard.";
            };

            presharedKeyFile = lib.mkOption {
              type = lib.types.nullOr secretFile;
              default = null;
              description = "Le fichier secret qui contient la clé partagée, s'il y en a une.";
            };
          };
        };
      }
    );
  };

  config = lib.mkIf (cfg.enable && cfg.links != { }) {
    assertions = lib.concatMap (name: [
      {
        assertion = !lib.any (pattern: covers pattern name) config.networking.firewall.trustedInterfaces;
        message = ''
          L'interface ${name} est gérée par Loquet (services.loquet.links) et ne peut pas être dans
          networking.firewall.trustedInterfaces. Retire-la : Loquet décide seul de ce qui y passe.
        '';
      }
      {
        assertion = builtins.match "[a-zA-Z0-9_-]{1,15}" name != null;
        message = ''
          services.loquet.links.${name} : ce nom est celui de l'interface. Il doit faire
          1 à 15 caractères, parmi les lettres sans accent, les chiffres, « - » et « _ ».
        '';
      }
    ]) (builtins.attrNames cfg.links);

    boot.kernelModules = [ "wireguard" ];

    systemd.services = lib.mapAttrs' (
      name: link: lib.nameValuePair "loquet-link-${name}" (linkService name link)
    ) cfg.links;
  };
}
