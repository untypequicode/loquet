# Le filtrage des liens : tout y est bloqué, sauf les autorisations des groupes.
#
# Il est chargé avec le pare-feu du système, en une seule transaction, et ne
# dépend pas de loquetd.
{ config, lib, ... }:

let
  cfg = config.services.loquet;
  address = import ./address.nix { inherit lib; };

  toSet = elements: "{ ${lib.concatStringsSep ", " elements} }";
  linkSet = toSet (map (name: ''"${name}"'') (builtins.attrNames cfg.links));

  byFamily = addresses: {
    ip = builtins.filter (value: !address.isIPv6 value) addresses;
    ip6 = builtins.filter address.isIPv6 addresses;
  };

  # Une règle par famille présente des deux côtés du lien.
  perFamily =
    group: rule:
    let
      own = byFamily cfg.links.${group.link}.addresses;
      members = byFamily group.addresses;
    in
    lib.concatMapStrings
      (
        family:
        lib.optionalString (own.${family} != [ ] && members.${family} != [ ]) ''
          ${rule family (toSet own.${family}) (toSet members.${family})}
        ''
      )
      [
        "ip"
        "ip6"
      ];

  toPortRange = { from, to }: if from == to then toString from else "${toString from}-${toString to}";

  # `side` : `dport` vers le service, `sport` pour ses réponses.
  acceptPorts =
    direction: side: ports:
    lib.concatMapStrings
      (
        protocol:
        lib.optionalString (ports.${protocol} != [ ]) ''
          ct direction ${direction} ${protocol} ${side} ${toSet (map toPortRange ports.${protocol})} accept
        ''
      )
      [
        "tcp"
        "udp"
      ];

  accept =
    direction: side: ports:
    if ports == null then "ct direction ${direction} accept" else acceptPorts direction side ports;

  # Chaque paquet est comparé aux autorisations, réponses comprises : retirer une
  # autorisation coupe donc aussi les connexions en cours.
  groupChains = index: group: ''
    chain group_${toString index}_in {
      ${accept "original" "dport" group.incoming}
      ${accept "reply" "sport" group.outgoing}
      jump icmp_allowed
    }

    chain group_${toString index}_out {
      ${accept "original" "dport" group.outgoing}
      ${accept "reply" "sport" group.incoming}
      jump icmp_allowed
    }
  '';

  groups = builtins.attrValues cfg.groups;
in
{
  config = lib.mkIf (cfg.enable && cfg.links != { }) {
    networking.nftables.enable = true;

    # Une acceptation dans une table n'empêche pas une autre de bloquer : le
    # pare-feu du système laisse passer les liens, la table de Loquet décide.
    # C'est la seule règle de ce genre : l'ADR 2 interdit celles du propriétaire.
    networking.firewall.extraInputRules = "iifname ${linkSet} accept";

    networking.nftables.tables.loquet = {
      family = "inet";
      content = ''
        set links {
          type ifname
          elements = ${linkSet}
        }

        chain input {
          type filter hook input priority filter; policy accept;
          iifname @links goto from_link
        }

        chain output {
          type filter hook output priority filter; policy accept;
          oifname @links goto to_link
        }

        # Ce PC ne sert de passage ni vers les membres, ni depuis eux.
        chain forward {
          type filter hook forward priority filter; policy accept;
          iifname @links drop
          oifname @links drop
        }

        chain from_link {
          jump new_tcp_starts_with_syn
          ${lib.concatImapStrings (
            index: group:
            perFamily group (
              family: own: members:
              ''iifname "${group.link}" ${family} saddr ${members} ${family} daddr ${own} jump group_${toString index}_in''
            )
          ) groups}
          drop
        }

        chain to_link {
          jump new_tcp_starts_with_syn
          ${lib.concatImapStrings (
            index: group:
            perFamily group (
              family: own: members:
              ''oifname "${group.link}" ${family} saddr ${own} ${family} daddr ${members} jump group_${toString index}_out''
            )
          ) groups}
          drop
        }

        # Le noyau suit aussi une connexion prise en cours de route. Sans cette
        # règle, une connexion entrante coupée puis oubliée reviendrait comme une
        # connexion sortante, au premier paquet renvoyé par ce PC.
        #
        # L'UDP n'a pas de début reconnaissable : un service qui écrit de lui-même
        # à un membre après un long silence compte comme du trafic sortant.
        chain new_tcp_starts_with_syn {
          ct state new tcp flags & (fin | syn | rst | ack) != syn drop
        }

        chain icmp_allowed {
          icmp type { echo-request, echo-reply } accept
          icmpv6 type { echo-request, echo-reply } accept
          ct state related icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
          ct state related icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
        }

        ${lib.concatImapStrings groupChains groups}
      '';
    };
  };
}
