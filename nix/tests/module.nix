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

  startAwayFrom = {
    gateway = "192.168.1.254";
    mac = "00:00:5e:00:53:01";
  };

  # Un lien direct entre deux PC du même propriétaire.
  pairWith = link: {
    links.wg-pair = lib.recursiveUpdate {
      addresses = [ "10.77.0.2" ];
      privateKeyFile = "/run/agenix/wg-pair";
      server = { inherit (server) publicKey; };
    } link;
    ownDevices.desktop = {
      link = "wg-pair";
      addresses = [ "10.77.0.1" ];
    };
  };

  # Un lien par un relais. `device` : celui d'alice.
  throughRelay =
    { server, device }:
    {
      services.loquet = {
        links.wg-friends.server = {
          relay = true;
        }
        // server;
        groups.friends.members.alice.devices.laptop = device;
      };
    };
  aliceKey = "YpoG92nYGaoZysOxoLcvndsiWL3RsnVZ+YPrsroC1Dc=";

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
      inherit ((evaluate module).services.loquet)
        links
        groups
        ownDevices
        services
        ;
    in
    (builtins.tryEval (builtins.deepSeq [ links groups ownDevices services ] true)).success;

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

    "un lien qui attend l'autre bout est accepté" =
      let
        module.services.loquet = pairWith { listenPort = 51871; };
      in
      failures module == [ ] && acceptsValues module;

    "un lien sans port ni serveur à joindre est refusé" =
      mentions [ "wg-pair" "server.endpoint" "listenPort" ]
        (failures {
          services.loquet = pairWith { };
        });

    "un appareil de Mes PC sur un lien inconnu est refusé" =
      mentions [ "ownDevices.desktop" "wg-typo" ]
        (failures {
          services.loquet.ownDevices.desktop = {
            link = "wg-typo";
            addresses = [ "10.77.0.1" ];
          };
        });

    "un appareil de Mes PC que le lien ne peut pas joindre est refusé" =
      mentions [ "ownDevices.desktop" "fd77::1" "IPv6" ]
        (failures {
          services.loquet.ownDevices.desktop = {
            link = "wg-friends";
            addresses = [ "fd77::1" ];
          };
        });

    "un appareil de Mes PC qui est aussi à un membre est refusé" =
      mentions [ "ownDevices.desktop" "groups.friends.members.alice" ]
        (failures {
          services.loquet.ownDevices.desktop = {
            link = "wg-friends";
            addresses = [ "10.90.0.3" ];
          };
        });

    "deux appareils de Mes PC à la même adresse sont refusés" =
      mentions [ "ownDevices.desktop" "ownDevices.tower" ]
        (failures {
          services.loquet.ownDevices = lib.genAttrs [ "desktop" "tower" ] (_: {
            link = "wg-friends";
            addresses = [ "10.90.0.9" ];
          });
        });

    "un lien dont le serveur est joint par un autre est accepté" =
      failures {
        services.loquet = pairWith { server.endpoint = "10.90.0.3:51871"; };
      } == [ ];

    "un lien dont le serveur est joint par lui-même est refusé" =
      mentions [ "wg-friends" "lui-même" ]
        (failures {
          services.loquet.groups.friends.members.bob.devices.box.addresses = [ "192.0.2.1" ];
        });

    "deux liens qui passent l'un dans l'autre sont refusés" =
      let
        messages = failures {
          services.loquet = lib.mkMerge [
            (pairWith { server.endpoint = "10.90.0.3:51871"; })
            { ownDevices.desktop.addresses = [ "192.0.2.1" ]; }
          ];
        };
      in
      lib.all (link: mentions [ link "lui-même" ] messages) [
        "wg-friends"
        "wg-pair"
      ];

    "un lien qui démarre loin d'un réseau connu ne démarre pas avec le système" =
      let
        module.services.loquet.links.wg-friends = { inherit startAwayFrom; };
        inherit ((evaluate module).services.loquet.links) wg-friends;
      in
      failures module == [ ] && acceptsValues module && !wg-friends.autoStart;

    "un réseau connu et autoStart ensemble sont refusés" =
      mentions [ "wg-friends" "startAwayFrom" "autoStart" ]
        (failures {
          services.loquet.links.wg-friends = {
            inherit startAwayFrom;
            autoStart = true;
          };
        });

    "un réseau connu sans adresse MAC valable est refusé" =
      !acceptsValues {
        services.loquet.links.wg-friends.startAwayFrom = startAwayFrom // {
          mac = "192.168.1.254";
        };
      };

    "un tunnel complet est accepté, et n'est permis que si on le demande" =
      let
        tunnel = module: (evaluate module).services.loquet.links.wg-friends.fullTunnel;
        module.services.loquet.links.wg-friends.fullTunnel = {
          allow = true;
          dns = [ "192.0.2.53" ];
          onFailure = "direct";
        };
      in
      acceptsValues module && (tunnel module).allow && (tunnel module).allowLan && !(tunnel { }).allow;

    "un lien par un relais est accepté, avec les clés de ses appareils" =
      let
        module.imports = [
          (throughRelay {
            server = { };
            device = {
              publicKey = aliceKey;
              presharedKeyFile = "/run/agenix/alice";
            };
          })
          {
            # Le même appareil dans un autre groupe, et un de Mes PC.
            services.loquet = {
              groups.work = {
                link = "wg-friends";
                members.alice.devices.laptop = {
                  addresses = [
                    "10.90.0.3"
                    "10.90.0.4"
                  ];
                  publicKey = aliceKey;
                };
              };
              ownDevices.desktop = {
                link = "wg-friends";
                addresses = [ "10.90.0.5" ];
                publicKey = "QfcdgfMDE1opQGr8hoP24oUF8aBFPMlYv2odI8o0JHo=";
              };
            };
          }
        ];
        inherit ((evaluate module).services.loquet.links.wg-friends) peers;
      in
      failures module == [ ]
      && acceptsValues module
      &&
        map (peer: peer.addresses) peers == [
          [ "10.90.0.5" ]
          [
            "10.90.0.3"
            "10.90.0.4"
          ]
        ];

    "un appareil sans clé est refusé derrière un relais" =
      mentions [ "groups.friends.members.alice.devices.laptop" "publicKey" "relais" ]
        (
          failures (throughRelay {
            server = { };
            device = { };
          })
        );

    "une clé d'appareil est refusée sans relais" =
      mentions [ "groups.friends.members.alice.devices.laptop" "n'est pas un relais" ]
        (
          failures (throughRelay {
            server.relay = false;
            device.publicKey = aliceKey;
          })
        );

    "un relais sans adresse est refusé" = mentions [ "wg-friends" "server.endpoint" ] (
      failures (throughRelay {
        server.endpoint = lib.mkForce null;
        device.publicKey = aliceKey;
      })
    );

    "un appareil qui a la clé du relais est refusé" = mentions [ "wg-friends" "relais lui-même" ] (
      failures (throughRelay {
        server = { };
        device = { inherit (server) publicKey; };
      })
    );

    "une adresse à deux clés derrière un relais est refusée" =
      mentions [ "wg-friends" "10.90.0.3" "clés différentes" ]
        (
          failures (
            lib.recursiveUpdate
              (throughRelay {
                server = { };
                device.publicKey = aliceKey;
              })
              {
                services.loquet.groups.friends.members.bob.devices.tower = {
                  addresses = [ "10.90.0.3" ];
                  publicKey = "QfcdgfMDE1opQGr8hoP24oUF8aBFPMlYv2odI8o0JHo=";
                };
              }
          )
        );

    "un relais joint par lui-même est refusé" = mentions [ "wg-friends" "lui-même" ] (
      failures (throughRelay {
        server = { };
        device = {
          publicKey = aliceKey;
          addresses = [ "192.0.2.1" ];
        };
      })
    );

    "un relais comme tunnel complet est refusé" =
      mentions [ "wg-friends" "relais" "fullTunnel" ]
        (failures {
          imports = [
            (throughRelay {
              server = { };
              device.publicKey = aliceKey;
            })
          ];
          services.loquet.links.wg-friends.fullTunnel.allow = true;
        });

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
