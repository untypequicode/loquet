# Les noms d'interface, au sens de nftables.
{ lib }:

{
  # Un joker de nftables (`wg*`) couvre aussi l'interface.
  covers =
    pattern: name:
    if lib.hasSuffix "*" pattern then
      lib.hasPrefix (lib.removeSuffix "*" pattern) name
    else
      pattern == name;
}
