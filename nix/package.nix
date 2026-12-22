{ lib, rustPlatform }:

rustPlatform.buildRustPackage {
  pname = "loquet";
  inherit ((lib.importTOML ../Cargo.toml).package) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  meta = {
    description = "Accès entre machines par WireGuard et Tailscale";
    mainProgram = "loquet";
    platforms = lib.platforms.linux;
  };
}
