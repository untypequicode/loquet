# Les types des clés WireGuard.
{ lib }:

{
  # `externalPath` refuse un chemin du Nix store, que tout le monde peut lire.
  secretFile = lib.types.externalPath;
  publicKey = lib.types.strMatching "[A-Za-z0-9+/]{43}=";
}
