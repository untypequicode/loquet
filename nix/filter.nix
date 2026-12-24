# Le filtrage des liens : tout y est bloqué, sauf les autorisations des groupes.
#
# Il est chargé avec le pare-feu du système, en une seule transaction, et ne
# dépend pas de loquetd, qui n'y ajoute que les ouvertures et les fermetures.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;

  toSet = elements: "{ ${lib.concatStringsSep ", " elements} }";
  inherit (config.services) tailscale;
  quote = map (name: ''"${name}"'');
  # Les liens importés n'existent pas encore : leur préfixe les bloque d'avance.
  wireguardNames = builtins.attrNames cfg.links ++ [ cfg.importedLinks ];
  wireguard = toSet (quote wireguardNames);
  linkSet = toSet (quote (wireguardNames ++ lib.optional tailscale.enable tailscale.interfaceName));

  # Remplies par `tailscale.nix`.
  ownDevices =
    interface: side:
    lib.optionalString tailscale.enable ''${interface} "${tailscale.interfaceName}" jump tailscale_${side}'';

  # Marque dans le noyau les échanges acceptés sur un lien. Un numéro au hasard,
  # de 0 à 127, qu'un autre pare-feu n'utilise sans doute pas.
  throughLink = "90";

  # Le début des demandes et des réponses du DHCP.
  dhcp = "udp sport . udp dport { 67 . 68, 547 . 546 }";

  # Les règles des groupes permanents, écrites par le même programme que celles des
  # ouvertures : les deux ne peuvent pas se contredire.
  permanentRules = pkgs.runCommand "loquet-permanent.nft" { } ''
    ${lib.getExe' cfg.package "loquetd"} rules ${cfg.configFile} > $out
  '';
in
{
  config = lib.mkIf cfg.enable {
    networking.nftables.enable = true;

    # Une acceptation dans une table n'empêche pas une autre de bloquer : le
    # pare-feu du système laisse passer les liens, la table de Loquet décide.
    # C'est la seule règle de ce genre : l'ADR 2 interdit celles du propriétaire.
    networking.firewall.extraInputRules = "iifname ${linkSet} accept";

    # Un rechargement a pu lire les ouvertures juste avant qu'elles changent.
    systemd.services.nftables.serviceConfig.ExecReload = lib.mkAfter [
      "-${config.systemd.package}/bin/systemctl start --no-block loquet-refresh.service"
    ];

    # Dit au pare-feu, avant son chargement, qu'il n'y a pas de coupure d'urgence.
    # Si le disque ne peut pas être lu, ce service échoue, et lui seul : le pare-feu
    # démarre avec les groupes coupés.
    systemd.services.loquet-lockdown = {
      description = "Coupure d'urgence de Loquet, au démarrage";
      after = [ "sysinit.target" ];
      before = [ "nftables.service" ];
      wantedBy = [ "nftables.service" ];
      unitConfig = {
        DefaultDependencies = false;
        RequiresMountsFor = "/var/lib/loquet";
      };
      path = [ pkgs.nftables ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe' cfg.package "loquetd"} boot /var/lib/loquet/lockdown";
        RuntimeDirectory = "loquetd";
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = true;
        CapabilityBoundingSet = "CAP_NET_ADMIN";
        NoNewPrivileges = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = "AF_NETLINK";
        SystemCallArchitectures = "native";
        UMask = "0077";
      };
    };

    networking.nftables.tables.loquet = {
      family = "inet";
      content = ''
        set links {
          type ifname
          flags interval
          elements = ${linkSet}
        }

        # Mes PC passe avant tout le reste : la coupure d'urgence n'y touche pas.
        chain input {
          type filter hook input priority filter; policy accept;
          ${ownDevices "iifname" "in"}
          jump own_wireguard_in
          iifname @links goto from_link
          jump shares_elsewhere
          jump not_spoofed
          jump stays_on_link
        }

        # Le trafic chiffré d'un tunnel complet passe à côté de lui, dans les deux sens. Avant
        # le contrôle du chemin de retour de NixOS (mangle + 10).
        chain encrypted {
          type filter hook prerouting priority mangle; policy accept;
          jump tunnel_mark
        }

        chain output {
          type filter hook output priority filter; policy accept;
          ${ownDevices "oifname" "out"}
          jump own_wireguard_out
          oifname @links goto to_link
          jump stays_on_link
        }

        # Ce PC ne sert de passage ni vers les autres machines, ni depuis elles, sauf
        # vers un port publié par Docker et autorisé.
        chain forward {
          type filter hook forward priority filter; policy accept;
          ${ownDevices "iifname" "forward"}
          ${ownDevices "oifname" "forward"}
          jump own_wireguard_forward
          iifname @links goto through_link
          oifname @links goto through_link
          jump not_spoofed
          jump stays_on_link
        }

        # Une machine d'un autre réseau qui utilise l'adresse d'un membre : les réponses
        # iraient au membre, par le lien. Pas Tailscale : avec un nœud de sortie, ses
        # routes couvrent toutes les adresses. Pendant un tunnel complet, le lien couvre
        # aussi le reste, sauf ce que la marque du trafic chiffré fait passer à côté.
        chain not_spoofed {
          ${dhcp} return
          fib saddr . mark oifname ${wireguard} drop
        }

        chain from_link {
          jump new_tcp_starts_with_syn
          jump groups_in
          jump tunnel_in
          drop
        }

        chain to_link {
          jump new_tcp_starts_with_syn
          jump groups_out
          jump tunnel_out
          drop
        }

        chain through_link {
          jump groups_forward
          jump tunnel_forward
          drop
        }

        # Fermer retire la route du membre. Sans cette règle, les données en attente
        # partiraient en clair par la passerelle, qui sait parfois le joindre.
        chain stays_on_link {
          ct label ${throughLink} ct state != related drop
        }

        # Seuls les échanges acceptés, de Mes PC ou d'un membre, sont marqués. Un échange né
        # sur le réseau local se présente aussi ici quand un lien démarre et prend l'adresse
        # de l'autre machine, comme ceux d'Internet avec un nœud de sortie Tailscale. Il est
        # bloqué, mais doit pouvoir reprendre ensuite.
        chain accept_own_device {
          ct label set ${throughLink} accept
        }

        # Tout ce qui vient d'un groupe passe par ici, et rien d'autre : la coupure
        # d'urgence vide ces chaînes. Celles de Mes PC sont à part, et jamais coupées.
        #
        # Le fichier les remplit quand il est sûr qu'aucune coupure n'est en cours
        # (loquet-lockdown.service, puis loquetd). S'il manque, tout est coupé.
        chain groups_in {
        }
        chain groups_out {
        }
        chain groups_forward {
        }
        include "/run/loquetd/groups.nf[t]"

        # Remplies par loquetd pendant un tunnel complet, et à part des groupes : la coupure
        # d'urgence n'y touche pas. Les trois dernières disent ce qui passe par lui en plus
        # des membres. Ce qui peut encore passer à côté est dans une autre table, qui reste
        # quand le pare-feu s'arrête (`src/bin/loquetd/tunnel.rs`).
        chain tunnel_mark {
        }
        chain tunnel_in {
        }
        chain tunnel_out {
        }
        chain tunnel_forward {
        }
        include "/run/loquetd/tunnel.nf[t]"

        # Le noyau suit aussi une connexion prise en cours de route. Sans cette
        # règle, une connexion entrante coupée puis oubliée reviendrait comme une
        # connexion sortante, au premier paquet renvoyé par ce PC.
        #
        # L'UDP n'a pas de début reconnaissable : un service qui écrit de lui-même
        # à un membre après un long silence compte comme du trafic sortant.
        chain new_tcp_starts_with_syn {
          ct state new tcp flags & (fin | syn | rst | ack) != syn drop
        }

        chain ping {
          icmp type { echo-request, echo-reply } goto accept_own_device
          icmpv6 type { echo-request, echo-reply } goto accept_own_device
        }

        chain icmp_errors {
          ct state related icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
          ct state related icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
        }

        # Le port de chaque partage : ses destinataires, puis plus personne. `groups_in` et
        # `groups_out` y passent avant les autorisations. La dernière le ferme au réseau local,
        # et la coupure d'urgence n'y touche pas.
        chain shares_in {
        }
        chain shares_out {
        }
        chain shares_elsewhere {
        }

        # Remplies par loquetd. Le fichier garde les ouvertures et leur échéance quand
        # le pare-feu est rechargé. Le joker évite une erreur s'il n'existe pas.
        chain openings_in {
        }
        chain openings_out {
        }
        chain openings_forward {
        }
        include "/run/loquetd/openings.nf[t]"

        include "${permanentRules}"
      '';
    };
  };
}
