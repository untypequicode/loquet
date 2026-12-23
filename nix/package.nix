{ lib, rustPlatform }:

rustPlatform.buildRustPackage {
  pname = "loquet";
  inherit ((lib.importTOML ../Cargo.toml).package) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../polkit
      ../src
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  # Les actions que `loquetd` demande à polkit.
  postInstall = ''
    install -Dm444 -t $out/share/polkit-1/actions polkit/*.policy
  '';

  meta = {
    description = "Accès entre machines par WireGuard et Tailscale";
    homepage = "https://github.com/untypequicode/loquet";
    license = lib.licenses.gpl3Only;
    mainProgram = "loquet";
    platforms = lib.platforms.linux;
  };
}
