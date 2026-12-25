# Les paquets des autres distributions : `.deb`, `.rpm` et Arch. Voir l'ADR 16.
#
# Leurs unités systemd et leur pare-feu viennent du module NixOS, avec d'autres chemins : ces
# règles ne sont écrites qu'une fois. Une adaptation qui ne trouve plus ce qu'elle doit changer
# fait échouer la construction.
{
  lib,
  pkgs,
  nixosSystem,
  loquetModule,
  release ? "1",
}:

let
  inherit (pkgs.stdenv.hostPlatform) system;
  inherit ((lib.importTOML ../Cargo.toml).package) version;

  firewall = "loquet-firewall.service";

  # Sans aucune bibliothèque : le même programme va à toutes les distributions.
  loquet = (pkgs.pkgsStatic.callPackage ./package.nix { }).overrideAttrs (old: {
    env = (old.env or { }) // {
      LOQUET_FIREWALL_UNIT = firewall;
    };
  });

  inherit
    (nixosSystem {
      modules = [
        loquetModule
        {
          nixpkgs.hostPlatform = system;
          services.loquet.enable = true;
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "none";
            fsType = "tmpfs";
          };
          system.stateVersion = lib.trivial.release;
        }
      ];
    })
    config
    ;
  cfg = config.services.loquet;

  # Pas encore pris en charge, ou sans objet hors de NixOS.
  left = [
    "loquet-full-tunnel"
    "loquet-network-setup"
  ];
  copyUnits =
    directory: units:
    lib.concatStrings (
      lib.mapAttrsToList
        (name: unit: ''
          cp ${pkgs.writeText "unit" unit.text} "${directory}/${name}"
        '')
        (
          lib.filterAttrs (
            name: _: lib.hasPrefix "loquet" name && !lib.any (l: lib.hasPrefix l name) left
          ) units
        )
    );

  # Ce que déclarerait NixOS : rien.
  configFile = pkgs.writeText "config.json" (
    builtins.toJSON {
      links = { };
      own_devices = [ ];
      chains = { };
      groups = [ ];
      tailscale = null;
      hosts = "/etc/hosts";
      primaries = { };
      services = { };
      dns_manager = null;
      full_tunnel = false;
    }
  );

  # Ce que la table de Loquet a examiné porte ces bits. Loin de ceux de Tailscale, de Docker et de
  # Kubernetes.
  mark = "0x4c000000";
  links = ''"${cfg.importedLinks}"'';

  table = pkgs.writeText "firewall.nft" ''
    table inet loquet
    delete table inet loquet
    table inet loquet {
    ${config.networking.nftables.tables.loquet.content}
    }
  '';

  # La garde : ce que la table de Loquet n'a pas examiné ne passe par aucun lien. Le noyau la
  # réserve au programme qui l'a chargée : un `flush ruleset` ne la touche pas. Sur une ligne,
  # pour `loquetd hold-guard`.
  guard =
    let
      chain =
        hook: interfaces:
        "chain ${hook} { type filter hook ${hook} priority security; policy accept; "
        + lib.concatMapStrings (
          interface: "${interface} ${links} meta mark & ${mark} != ${mark} drop; "
        ) interfaces
        + "}; ";
    in
    pkgs.writeText "guard.nft" (
      "table inet loquet_guard { flags owner; "
      + chain "input" [ "iifname" ]
      + chain "output" [ "oifname" ]
      + chain "forward" [
        "iifname"
        "oifname"
      ]
      + "}\n"
    );

  tree = pkgs.runCommand "loquet-${version}-tree" { } ''
    mkdir -p $out/usr/bin $out/usr/lib/{loquet,modules-load.d,sysusers.d,systemd/{system,user},tmpfiles.d}
    cd $out/usr
    cp ${loquet}/bin/* bin/
    mkdir -p share/doc/loquet
    cp -r ${loquet}/share/* share/
    cp ${../LICENSE} share/doc/loquet/copyright

    cp ${configFile} lib/loquet/config.json
    cp ${guard} lib/loquet/guard.nft
    cp ${table} lib/loquet/firewall.nft
    chmod -R u+w .
    replace() { # <fichier> <ancien> <nouveau>
      substituteInPlace "$1" --replace-fail "$2" "$3"
    }
    permanent=$(grep -o '/nix/store/[^"]*-loquet-permanent.nft' lib/loquet/firewall.nft)
    cp "$permanent" lib/loquet/permanent.nft
    replace lib/loquet/firewall.nft "$permanent" /usr/lib/loquet/permanent.nft
    for chain in from_link to_link through_link; do
      replace lib/loquet/firewall.nft "chain $chain {" \
        "chain $chain {
      meta mark set meta mark | ${mark}"
    done

    cd lib/systemd
    ${copyUnits "system" config.systemd.units}
    ${copyUnits "user" config.systemd.user.units}
    chmod -R u+w .
    sed -i -E \
      -e '/^Environment="?(PATH|LOCALE_ARCHIVE|TZDIR)=/d' \
      -e '/^X-/d' \
      -e 's|${cfg.configFile}|/usr/lib/loquet/config.json|g' \
      -e 's|/etc/${cfg.configPath}|/usr/lib/loquet/config.json|g' \
      -e 's|${cfg.package}/bin/|/usr/bin/|g' \
      -e 's|/nix/store/[^ /]*/s?bin/||g' \
      -e 's|nftables\.service|${firewall}|g' \
      system/* user/*
    # NixOS le charge après sysinit.target. Sous Debian, cloud-init fait passer le réseau avant.
    replace system/loquet-lockdown.service After=sysinit.target After=local-fs.target
    replace system/loquet-hosts.service "Hôtes de NixOS" "Hôtes de ce PC"
    # Jamais de lien sans la garde.
    replace system/loquet-imported-link@.service "=${firewall}" "=${firewall} loquet-guard.service"
    # Lancé par `sh` : sinon, SELinux interdit `ip` à systemd, et l'interface resterait.
    replace system/loquet-imported-link@.service "ExecStopPost=-ip link delete dev %i" \
      "ExecStopPost=-/bin/sh -c 'exec ip link delete dev %i'"
    replace system/loquet-refresh.service "WantedBy=" "WantedBy=loquet-guard.service "
    cp ${../packaging/systemd}/* system/

    cp ${../packaging/sysusers.conf} ../sysusers.d/loquet.conf
    echo wireguard > ../modules-load.d/loquet.conf
    printf '%s\n' ${lib.escapeShellArgs (builtins.filter (lib.hasInfix "/run/loquet/") config.systemd.tmpfiles.rules)} > ../tmpfiles.d/loquet.conf
    test -s ../tmpfiles.d/loquet.conf

    if grep -rI /nix/store $out/usr/lib $out/usr/share; then
      echo "a path of the Nix store is left"
      exit 1
    fi
  '';

  # Les mêmes scripts partout : seul change ce que chaque gestionnaire de paquets leur dit.
  callers = {
    deb = {
      preinst = ''[ "$1" = install ] || exit 0'';
      postinst = ''[ "$1" = configure ] || exit 0; if [ -e /run/loquet-first-install ]; then action=install; else action=upgrade; fi; rm -f /run/loquet-first-install'';
      prerm = ''[ "$1" = remove ] || exit 0'';
      postrm = "action=$1";
    };
    rpm = {
      postinst = ''if [ "$1" = 1 ]; then action=install; else action=upgrade; fi'';
      prerm = ''[ "$1" = 0 ] || exit 0'';
      postrm = ''[ "$1" = 0 ] || exit 0; action=remove'';
    };
    archlinux = {
      postinst = "action=install";
      postupgrade = "action=upgrade";
      prerm = "";
      postrm = "action=remove";
    };
  };
  scripts =
    packager:
    pkgs.runCommand "loquet-${packager}-scripts" { } (
      ''
        mkdir $out
        cd ${tree}/usr/lib/systemd
        system=$(grep -l '^\[Install\]' system/* | xargs -n1 basename | xargs)
        user=$(grep -l '^\[Install\]' user/* | xargs -n1 basename | xargs)
        all=$(ls system | grep -v @ | xargs)
      ''
      + lib.concatStrings (
        lib.mapAttrsToList (name: line: ''
          {
            echo '#!/bin/sh'
            echo 'set -e'
            echo ${lib.escapeShellArg line}
            echo "system='$system'"
            echo "user='$user'"
            echo "all='$all'"
            cat ${../packaging/scripts}/${if name == "postupgrade" then "postinst" else name}.sh
          } > $out/${name}
        '') callers.${packager}
      )
    );

  common = {
    name = "loquet";
    inherit version;
    inherit release;
    arch = pkgs.go.GOARCH;
    platform = "linux";
    maintainer = "untypequicode <106162530+untypequicode@users.noreply.github.com>";
    description = "Decide who can reach what on this PC, through WireGuard";
    homepage = "https://github.com/untypequicode/loquet";
    license = "GPL-3.0-only";
    section = "net";
  };
  packagers = {
    deb = {
      depends = [
        "iproute2"
        "nftables (>= 1.0.9)"
        "polkitd"
        "systemd (>= 255)"
        "wireguard-tools"
      ];
      recommends = [
        "dbus-user-session"
        "libnotify-bin"
      ];
    };
    rpm = {
      depends = [
        "iproute"
        "nftables >= 1.0.9"
        "policycoreutils"
        "polkit"
        "systemd >= 255"
        "wireguard-tools"
      ];
      suggests = [ "libnotify" ];
      contents = [
        {
          src = "${../packaging/loquet.cil}";
          dst = "/usr/share/selinux/packages/loquet.cil";
        }
      ];
    };
    archlinux.depends = [
      "iproute2"
      "nftables"
      "polkit"
      "systemd"
      "wireguard-tools"
    ];
  };

  package =
    packager: fields:
    let
      directory = scripts packager;
      settings =
        common
        // fields
        // {
          scripts = {
            postinstall = "${directory}/postinst";
            preremove = "${directory}/prerm";
            postremove = "${directory}/postrm";
          }
          // lib.optionalAttrs (packager == "deb") { preinstall = "${directory}/preinst"; };
        }
        // lib.optionalAttrs (packager == "archlinux") {
          archlinux.scripts.postupgrade = "${directory}/postupgrade";
        };
    in
    ''
      # Les fichiers un par un : les dossiers communs sont à d'autres paquets.
      find ${tree}/usr -type f -printf '%P\n' | sort | jq -Rn --slurpfile settings ${pkgs.writeText "nfpm.json" (builtins.toJSON settings)} \
        '$settings[0] | . + { contents: ((.contents // []) + [inputs | { src: "${tree}/usr/\(.)", dst: "/usr/\(.)" }]) }' > nfpm.json
      nfpm package --config nfpm.json \
        --packager ${packager} --target $out/
    '';
in
pkgs.runCommand "loquet-linux-packages-${version}"
  {
    nativeBuildInputs = [
      pkgs.jq
      pkgs.nfpm
    ];
    # La même construction donne le même fichier.
    SOURCE_DATE_EPOCH = "315532800";
    passthru = { inherit loquet tree; };
  }
  ''
    mkdir $out
    ${lib.concatStrings (lib.mapAttrsToList package packagers)}
  ''
