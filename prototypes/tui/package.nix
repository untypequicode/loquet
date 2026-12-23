{ lib, rustPlatform }:

rustPlatform.buildRustPackage {
  pname = "tui-mockup";
  version = "0.0.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./src
    ];
  };
  cargoLock.lockFile = ./Cargo.lock;

  meta = {
    description = "Maquette jetable du TUI de Loquet, avec de fausses données";
    mainProgram = "tui-mockup";
    platforms = lib.platforms.linux;
  };
}
