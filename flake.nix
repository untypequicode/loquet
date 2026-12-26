{
  description = "Loquet : qui peut joindre quoi, entre ce PC et les machines reliées par un réseau privé";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      forAllSystems =
        f: lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        loquet = pkgs.callPackage ./nix/package.nix { };
        # Sans aucune bibliothèque : l'image ne contient que ce programme.
        loquet-relay = pkgs.pkgsStatic.callPackage ./nix/relay.nix { };
        loquet-relay-image = pkgs.callPackage ./nix/relay-image.nix { inherit loquet-relay; };
        # Les paquets des autres distributions : `.deb`, `.rpm` et Arch.
        linux-packages = pkgs.callPackage ./nix/linux-packages.nix {
          inherit (lib) nixosSystem;
          loquetModule = self.nixosModules.loquet;
        };
        default = loquet;
      });

      nixosModules = rec {
        loquet =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/module.nix ];
            services.loquet.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.loquet;
          };
        default = loquet;
      };

      checks = forAllSystems (
        pkgs:
        let
          vmTest =
            file:
            pkgs.testers.runNixOSTest (
              import file {
                inherit lib;
                loquetModule = self.nixosModules.loquet;
              }
            );
          relayTest =
            file:
            pkgs.testers.runNixOSTest (
              import file {
                inherit lib;
                loquetModule = self.nixosModules.loquet;
                relayImage = self.packages.${pkgs.stdenv.hostPlatform.system}.loquet-relay-image;
              }
            );
        in
        {
          linux-packages = self.packages.${pkgs.stdenv.hostPlatform.system}.linux-packages;
          docker = vmTest ./nix/tests/docker.nix;
          full-tunnel = vmTest ./nix/tests/full-tunnel.nix;
          full-tunnel-away = vmTest ./nix/tests/full-tunnel-away.nix;
          full-tunnel-import = vmTest ./nix/tests/full-tunnel-import.nix;
          full-tunnel-networkmanager = vmTest ./nix/tests/full-tunnel-networkmanager.nix;
          full-tunnel-tailscale = vmTest ./nix/tests/full-tunnel-tailscale.nix;
          lockdown = vmTest ./nix/tests/lockdown.nix;
          module = import ./nix/tests/module.nix {
            inherit lib pkgs;
            inherit (lib) nixosSystem;
            loquetModule = self.nixosModules.loquet;
          };
          check = vmTest ./nix/tests/check.nix;
          direct-links = vmTest ./nix/tests/direct-links.nix;
          own-devices = vmTest ./nix/tests/own-devices.nix;
          tailscale-member = vmTest ./nix/tests/tailscale-member.nix;
          address-conflicts = vmTest ./nix/tests/address-conflicts.nix;
          member-page = vmTest ./nix/tests/member-page.nix;
          names = vmTest ./nix/tests/names.nix;
          export-nix = vmTest ./nix/tests/export-nix.nix;
          notification = vmTest ./nix/tests/notification.nix;
          import = vmTest ./nix/tests/import.nix;
          openings = vmTest ./nix/tests/openings.nix;
          phone-file = vmTest ./nix/tests/phone-file.nix;
          permanent-group = vmTest ./nix/tests/permanent-group.nix;
          full-tunnel-relay = relayTest ./nix/tests/full-tunnel-relay.nix;
          docs = relayTest ./nix/tests/docs.nix;
          docs-en = relayTest ./nix/tests/docs-en.nix;
          relay = relayTest ./nix/tests/relay.nix;
          relay-hostile = relayTest ./nix/tests/relay-hostile.nix;
          server-address = relayTest ./nix/tests/server-address.nix;
          relay-invitations = relayTest ./nix/tests/relay-invitations.nix;
          relay-tui = relayTest ./nix/tests/relay-tui.nix;
          restricted-group = vmTest ./nix/tests/restricted-group.nix;
          services = vmTest ./nix/tests/services.nix;
          share = vmTest ./nix/tests/share.nix;
          share-tailscale = vmTest ./nix/tests/share-tailscale.nix;
          share-tui = vmTest ./nix/tests/share-tui.nix;
          status = vmTest ./nix/tests/status.nix;
          tray = vmTest ./nix/tests/tray.nix;
          tui = vmTest ./nix/tests/tui.nix;
          tui-manage = vmTest ./nix/tests/tui-manage.nix;
          tui-tailscale = vmTest ./nix/tests/tui-tailscale.nix;
        }
      );

      apps = forAllSystems (
        pkgs:
        let
          packages = self.packages.${pkgs.stdenv.hostPlatform.system};
          test = pkgs.writeShellApplication {
            name = "test-linux-packages";
            runtimeInputs = with pkgs; [
              cdrkit
              curl
              openssh
              qemu_kvm
            ];
            runtimeEnv = {
              PACKAGES = packages.linux-packages;
              NEWER_PACKAGES = packages.linux-packages.override { release = "2"; };
              RELAY = packages.loquet-relay;
            };
            text = "exec ${pkgs.runtimeShell} ${./packaging}/test.sh \"$@\"";
          };
        in
        {
          # Les paquets dans de vraies distributions, avec Internet : voir `packaging/test.sh`.
          test-linux-packages = {
            type = "app";
            program = lib.getExe test;
            meta.description = "Essaie les paquets dans des VM Debian, Ubuntu, Fedora ou Arch";
          };
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            clippy
            dbus
            pkg-config
            rust-analyzer
            rustc
            rustfmt
          ];
        };

        # Pour `site/`.
        site = pkgs.mkShellNoCC {
          packages = with pkgs; [
            nodejs_24
            pnpm
          ];
        };

        # Pour `android/`, avec le SDK de Google. S'en servir, c'est accepter sa licence.
        android =
          let
            google = import nixpkgs {
              inherit (pkgs.stdenv.hostPlatform) system;
              config = {
                allowUnfree = true;
                android_sdk.accept_license = true;
              };
            };
            sdk =
              (google.androidenv.composeAndroidPackages {
                platformVersions = [ "37.2" ];
                buildToolsVersions = [
                  "36.0.0"
                  "37.0.0"
                ];
              }).androidsdk;
            home = "${sdk}/libexec/android-sdk";
          in
          pkgs.mkShell {
            packages = [
              pkgs.gradle_9
              pkgs.jdk21
            ];
            ANDROID_HOME = home;
            GRADLE_OPTS = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${home}/build-tools/37.0.0/aapt2";
          };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
