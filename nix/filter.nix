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
  # Les liens importés n'existent pas encore : leur préfixe les bloque d'avance.
  linkSet = toSet (map (name: ''"${name}"'') (builtins.attrNames cfg.links ++ [ cfg.importedLinks ]));

  # Marque dans le noyau les échanges qui passent par un lien. Un numéro au hasard,
  # de 0 à 127, qu'un autre pare-feu n'utilise sans doute pas.
  throughLink = "90";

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

    networking.nftables.tables.loquet = {
      family = "inet";
      content = ''
        set links {
          type ifname
          flags interval
          elements = ${linkSet}
        }

        chain input {
          type filter hook input priority filter; policy accept;
          iifname @links ct label set ${throughLink} goto from_link
          # Une machine d'un autre réseau qui utilise l'adresse d'un membre : les
          # réponses iraient au membre, par le lien.
          fib saddr oifname @links drop
          jump stays_on_link
        }

        chain output {
          type filter hook output priority filter; policy accept;
          oifname @links ct label set ${throughLink} goto to_link
          jump stays_on_link
        }

        # Ce PC ne sert de passage ni vers les membres, ni depuis eux, sauf vers un
        # port publié par Docker et autorisé.
        chain forward {
          type filter hook forward priority filter; policy accept;
          iifname @links ct label set ${throughLink} goto through_link
          oifname @links ct label set ${throughLink} goto through_link
          fib saddr oifname @links drop
          jump stays_on_link
        }

        chain from_link {
          jump new_tcp_starts_with_syn
          jump permanent_in
          jump openings_in
          drop
        }

        chain to_link {
          jump new_tcp_starts_with_syn
          jump permanent_out
          jump openings_out
          drop
        }

        chain through_link {
          jump permanent_forward
          jump openings_forward
          drop
        }

        # Fermer retire la route du membre. Sans cette règle, les données en attente
        # partiraient en clair par la passerelle, qui sait parfois le joindre.
        chain stays_on_link {
          ct label ${throughLink} ct state != related drop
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

        chain ping {
          icmp type { echo-request, echo-reply } accept
          icmpv6 type { echo-request, echo-reply } accept
        }

        chain icmp_errors {
          ct state related icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
          ct state related icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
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
