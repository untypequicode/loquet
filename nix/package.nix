{
  lib,
  dbus,
  pkg-config,
  rustPlatform,
}:

rustPlatform.buildRustPackage {
  pname = "loquet";
  inherit ((lib.importTOML ../Cargo.toml).package) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../icons
      ../polkit
      ../relay/Cargo.toml
      ../relay/control
      ../src
    ];
  };
  # Cargo lit aussi le relais, sans le compiler.
  postPatch = ''
    mkdir -p relay/src && touch relay/src/main.rs
  '';
  cargoBuildFlags = [ "--package=loquet" ];
  cargoTestFlags = [ "--package=loquet" ];
  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ dbus ];

  # Les actions que `loquetd` demande à polkit, et les icônes de la barre.
  postInstall = ''
    install -Dm444 -t $out/share/polkit-1/actions polkit/*.policy
    install -Dm444 -t $out/share/icons/hicolor/scalable/apps icons/*.svg
  '';

  meta = {
    description = "Accès entre machines par WireGuard et Tailscale";
    homepage = "https://github.com/untypequicode/loquet";
    license = lib.licenses.gpl3Only;
    mainProgram = "loquet";
    platforms = lib.platforms.linux;
  };
}
