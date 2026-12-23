# Ce que le module refuse de compiler, avec quel message.
{
  lib,
  pkgs,
  nixosSystem,
  loquetModule,
}:

let
  evaluate =
    module:
    (nixosSystem {
      modules = [
        loquetModule
        {
          nixpkgs.hostPlatform = pkgs.stdenv.hostPlatform.system;
          system.stateVersion = lib.trivial.release;
          services.loquet = {
            enable = true;
            links.wg-friends = {
              addresses = [ "10.90.0.2" ];
              privateKeyFile = "/run/agenix/wg-friends";
              inherit server;
            };
            groups.friends = {
              link = "wg-friends";
              members.alice.devices.laptop.addresses = [ "10.90.0.3" ];
            };
          };
        }
        module
      ];
    }).config;

  server = {
    publicKey = "8wRKHSUnkHMSMYp0ObY0uTXmsjnKSZXvzldchvmGGiY=";
    endpoint = "192.0.2.1:51820";
  };

  # Les messages de Loquet seulement : ce système n'a pas de disque.
  failures =
    module:
    builtins.filter (lib.hasInfix "services.loquet") (
      map (check: check.message) (builtins.filter (check: !check.assertion) (evaluate module).assertions)
    );

  # Le message vient alors du système de types de NixOS.
  acceptsValues =
    module:
    let
      inherit ((evaluate module).services.loquet) links groups services;
    in
    (builtins.tryEval (builtins.deepSeq [ links groups services ] true)).success;

  mentions =
    words: messages: lib.any (message: lib.all (word: lib.hasInfix word message) words) messages;

  results = {
    "une configuration correcte est acceptée" = failures { } == [ ] && acceptsValues { };

    "l'icône de la barre n'est lancée que si on la demande" =
      let
        starts = module: (evaluate module).systemd.user.services ? loquet-tray;
      in
      !starts { } && starts { services.loquet.tray.enable = true; };

    "un lien dans trustedInterfaces est refusé" =
      mentions [ "trustedInterfaces" "wg-friends" ]
        (failures {
          networking.firewall.trustedInterfaces = [ "wg-friends" ];
        });

    "un lien couvert par un joker de trustedInterfaces est refusé" =
      mentions [ "trustedInterfaces" "wg-friends" ]
        (failures {
          networking.firewall.trustedInterfaces = [ "wg*" ];
        });

    "les liens importés dans trustedInterfaces sont refusés" =
      lib.all
        (
          pattern:
          mentions [ "trustedInterfaces" "loquet import" ] (failures {
            networking.firewall.trustedInterfaces = [ pattern ];
          })
        )
        [
          "lq-freebox"
          "lq-*"
          "l*"
        ];

    "un lien de NixOS au nom réservé aux liens importés est refusé" =
      mentions [ "lq-" "loquet import" ]
        (failures {
          services.loquet.links.lq-other = {
            addresses = [ "10.91.0.2" ];
            privateKeyFile = "/run/agenix/other";
            inherit server;
          };
        });

    "une autre interface dans trustedInterfaces est acceptée" =
      failures { networking.firewall.trustedInterfaces = [ "br0" ]; } == [ ];

    "Tailscale dans trustedInterfaces est refusé" =
      mentions [ "trustedInterfaces" "tailscale0" ]
        (failures {
          services.tailscale.enable = true;
          networking.firewall.trustedInterfaces = [ "tailscale0" ];
        });

    "Tailscale sans interface réseau est refusé" = mentions [ "userspace-networking" ] (failures {
      services.tailscale = {
        enable = true;
        interfaceName = "userspace-networking";
      };
    });

    "Tailscale est accepté" = failures { services.tailscale.enable = true; } == [ ];

    "un groupe dont le lien n'existe pas est refusé" = mentions [ "friends" "wg-typo" ] (failures {
      services.loquet.groups.friends.link = lib.mkForce "wg-typo";
    });

    "une adresse de membre que le lien ne peut pas joindre est refusée" =
      mentions [ "friends" "fd90::3" "IPv6" ]
        (failures {
          services.loquet.groups.friends.members.alice.devices.laptop.addresses = [ "fd90::3" ];
        });

    "un appareil principal inconnu est refusé" =
      mentions [ "alice" "primaryDevice" "phone" ]
        (failures {
          services.loquet.groups.friends.members.alice.primaryDevice = "phone";
        });

    "deux appareils principaux pour un membre sont refusés" =
      mentions [ "alice" "primaryDevice" "laptop, phone" ]
        (failures {
          services.loquet.groups = {
            friends.members.alice.primaryDevice = "laptop";
            work = {
              link = "wg-friends";
              members.alice = {
                devices.phone.addresses = [ "10.90.0.5" ];
                primaryDevice = "phone";
              };
            };
          };
        });

    "un nom de lien trop long pour une interface est refusé" =
      mentions [ "wg-much-too-long-name" ]
        (failures {
          services.loquet.links.wg-much-too-long-name = {
            addresses = [ "10.91.0.2" ];
            privateKeyFile = "/run/agenix/other";
            inherit server;
          };
        });

    "une clé copiée dans le Nix store est refusée" =
      !acceptsValues {
        services.loquet.links.wg-friends.privateKeyFile = lib.mkForce "${builtins.toFile "key" "x"}";
      };

    "une plage d'adresses à la place d'une adresse est refusée" =
      !acceptsValues {
        services.loquet.groups.friends.members.alice.devices.laptop.addresses = [ "0.0.0.0/0" ];
      };

    "des services nommés et des ports exclus sont acceptés" = acceptsValues {
      services.loquet = {
        services.Factorio.udp = [ 34197 ];
        groups.friends.incoming = {
          services = [ "Factorio" ];
          tcp = [
            {
              from = 3000;
              to = 3999;
              except = [
                "T3 Code"
                3306
                {
                  from = 3380;
                  to = 3390;
                }
              ];
            }
          ];
        };
      };
    };
  };

  failed = builtins.attrNames (lib.filterAttrs (_: passed: !passed) results);
in
if failed == [ ] then
  pkgs.runCommand "loquet-module" { } "touch $out"
else
  throw "Tests du module en échec : ${lib.concatStringsSep " ; " failed}"
