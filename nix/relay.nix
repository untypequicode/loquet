# Le relais à héberger soi-même (relay/). Un paquet à part : `loquet` n'en a pas besoin.
{ lib, rustPlatform }:

rustPlatform.buildRustPackage {
  pname = "loquet-relay";
  inherit ((lib.importTOML ../relay/Cargo.toml).package) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../relay/Cargo.toml
      ../relay/control
      ../relay/src
    ];
  };
  # Cargo lit aussi l'autre paquet du dépôt, sans le compiler.
  postPatch = "mkdir src && touch src/lib.rs";
  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags = [ "--package=loquet-relay" ];
  cargoTestFlags = [ "--package=loquet-relay" ];

  meta = {
    description = "Relais WireGuard aveugle entre des PC protégés par Loquet";
    homepage = "https://github.com/untypequicode/loquet";
    license = lib.licenses.gpl3Only;
    mainProgram = "loquet-relay";
    platforms = lib.platforms.linux;
  };
}
