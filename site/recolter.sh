#!/usr/bin/env bash
# Joue les commandes du site dans des machines virtuelles, en français puis en anglais, et range
# ici les démos que les pages montrent et ce que chaque commande a répondu.
set -euo pipefail
cd "$(dirname "$0")"
francais=$(nix build ..#checks.x86_64-linux.docs --no-link --print-out-paths -L)
anglais=$(nix build ..#checks.x86_64-linux.docs-en --no-link --print-out-paths -L)
install -m644 "$francais/sorties.json" src/data/sorties.json
install -m644 "$anglais/sorties.json" src/data/sorties.en.json
mkdir -p public/demos/en
for scene in accueil $(grep -rhoP '<Demo scene="\K[^"]+' src | sort -u); do
  install -m644 "$francais/$scene.cast" public/demos/
  install -m644 "$anglais/$scene.cast" public/demos/en/
done
