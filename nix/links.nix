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

  # Celles des membres, et celles de Mes PC déclarées sur ce lien.
  addressesBehind =
    linkName:
    lib.unique (
      lib.concatMap (declared: declared.addresses) (
        builtins.filter (declared: declared.link == linkName) (
          builtins.attrValues cfg.groups ++ builtins.attrValues cfg.ownDevices
        )
      )
    );

  # Les liens par lesquels passe le trafic chiffré de celui-ci. Seulement pour un serveur
  # donné par son adresse : loquetd refait ce calcul avec celle d'un nom.
  carriers =
    linkName:
    let
      inherit (cfg.links.${linkName}.server) endpoint;
      host = if endpoint == null then null else builtins.match "\\[?([^]]*)]?:[0-9]+" endpoint;
    in
    lib.optionals (host != null) (
      builtins.filter (other: builtins.elem (builtins.head host) (addressesBehind other)) (
        builtins.attrNames cfg.links
      )
    );
  passesThroughItself =
    linkName:
    let
      keys = map (key: {
        inherit key;
      });
    in
    lib.any ({ key }: key == linkName) (
      builtins.genericClosure {
        startSet = keys (carriers linkName);
        operator = { key }: keys (carriers key);
      }
    );

  inherit (import ./interface.nix { inherit lib; }) covers;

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
      wantedBy = lib.optionals link.autoStart [
        "multi-user.target"
        "nftables.service"
      ];

      # Le fichier de la clé ou le DNS du serveur peuvent manquer au démarrage.
      startLimitIntervalSec = 0;
      environment.WG_ENDPOINT_RESOLUTION_RETRIES = "1";

      path = [
        pkgs.iproute2
        pkgs.nftables
        pkgs.util-linux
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
          ${lib.optionalString (link.listenPort != null) "listen-port ${toString link.listenPort}"} \
          peer ${link.server.publicKey} \
          ${lib.optionalString hasPresharedKey ''preshared-key "$CREDENTIALS_DIRECTORY/preshared-key"''} \
          ${lib.optionalString (
            link.server.endpoint != null
          ) "endpoint ${lib.escapeShellArg link.server.endpoint} persistent-keepalive 25"}
        ${lib.concatMapStrings (own: ''
          ip address add ${address.toHostPrefix own} dev ${name}
        '') (lib.unique link.addresses)}
        ip link set dev ${name} ${lib.optionalString (link.mtu != null) "mtu ${toString link.mtu}"} up

        # Le même verrou que loquetd : l'un des deux voit toujours les dernières adresses.
        if [ -e /run/loquetd/links.lock ]; then
          exec 9< /run/loquetd/links.lock
          flock 9
        fi

        # Mes PC, les membres des groupes permanents, et ce que loquetd a ouvert, sauf les
        # adresses qui couperaient le réseau. Après le reste : `usable` lit dans le
        # noyau les adresses de ce PC et celle du serveur.
        prefixes=$(
          {
            printf '%s\n' ${lib.escapeShellArgs (addressesBehind name)}
            cat /run/loquetd/links/${name} 2> /dev/null || true
          } | sed 's|/.*||; /^$/d' | sort -u | \
            ${lib.getExe' cfg.package "loquetd"} usable \
              /etc/${cfg.configPath} /var/lib/loquet/groups.json ${name}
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

          listenPort = lib.mkOption {
            type = lib.types.nullOr lib.types.port;
            default = null;
            example = 51871;
            description = ''
              Le port UDP où attendre l'autre bout, quand il se connecte à ce PC. Loquet n'ouvre
              pas ce port dans le pare-feu du système : c'est à toi de choisir d'où il est
              joignable, par exemple avec `networking.firewall.interfaces.<nom>.allowedUDPPorts`.
            '';
          };

          autoStart = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = ''
              Si le lien démarre avec le système. Sinon, Loquet ne le démarre et ne l'arrête
              jamais de lui-même : c'est à toi ou à un autre programme de le faire, avec
              `systemctl start` et `systemctl stop` sur `loquet-link-<nom>.service`. Il s'arrête
              quand même avec le pare-feu.
            '';
          };

          server = {
            publicKey = lib.mkOption {
              type = publicKey;
              description = "La clé publique du serveur WireGuard, ou de l'autre bout d'un lien direct.";
            };

            endpoint = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "vpn.example.org:51820";
              description = ''
                L'adresse et le port du serveur WireGuard. Sans elle, c'est lui qui se connecte à
                ce PC, sur `listenPort`.
              '';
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
      {
        assertion = cfg.links.${name}.server.endpoint != null || cfg.links.${name}.listenPort != null;
        message = ''
          services.loquet.links.${name} : donne server.endpoint, listenPort, ou les deux. Sans eux,
          aucun des deux bouts ne peut joindre l'autre.
        '';
      }
      {
        assertion = !passesThroughItself name;
        message = ''
          services.loquet.links.${name} : l'adresse de son serveur est celle d'un appareil joint par
          ce même lien, directement ou à travers un autre lien. Il passerait dans lui-même.
        '';
      }
    ]) (builtins.attrNames cfg.links);

    systemd.services = lib.mapAttrs' (
      name: link: lib.nameValuePair "loquet-link-${name}" (linkService name link)
    ) cfg.links;
  };
}
