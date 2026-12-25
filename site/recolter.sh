#!/usr/bin/env bash
# Joue les commandes du site dans des machines virtuelles, puis range ici les démos que les
# pages montrent et ce que chaque commande a répondu.
set -euo pipefail
cd "$(dirname "$0")"
recolte=$(nix build ..#checks.x86_64-linux.docs --no-link --print-out-paths -L)
install -m644 "$recolte/sorties.json" src/data/sorties.json
rm -f public/demos/*.cast
for scene in $(grep -rhoP '<Demo scene="\K[^"]+' src | sort -u); do
  install -m644 "$recolte/$scene.cast" public/demos/
done
