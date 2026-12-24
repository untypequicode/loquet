# Les options d'un appareil joint par un relais : le relais ne fait que transmettre, c'est
# avec l'appareil lui-même que ce PC échange.
{ lib }:

let
  inherit (import ./keys.nix { inherit lib; }) publicKey secretFile;
in
{
  publicKey = lib.mkOption {
    type = lib.types.nullOr publicKey;
    default = null;
    description = ''
      La clé publique de l'appareil. Seulement, et toujours, si le lien passe par un relais
      (`server.relay`).
    '';
  };

  presharedKeyFile = lib.mkOption {
    type = lib.types.nullOr secretFile;
    default = null;
    description = "Le fichier secret qui contient la clé partagée avec cet appareil, s'il y en a une.";
  };
}
