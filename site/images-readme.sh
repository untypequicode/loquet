#!/usr/bin/env bash
# Refait les images des README à partir des démos et des images de partage du site, déjà
# construit : `pnpm build` d'abord.
set -euo pipefail
cd "$(dirname "$0")"
images=../docs/images
police=$(nix build nixpkgs#jetbrains-mono --no-link --print-out-paths)/share/fonts/truetype
# Les couleurs de la démo du site : le fond, le texte, puis les seize du terminal.
couleurs=19191b,dcdce0,2b2b2f,ff8f8f,4cc38a,ffc23d,8ab4ff,d0a8ff,6fd3dd,dcdce0,8d8d97,ffb0b0,7fdcae,ffdc92,b3ceff,e2c9ff,a4e6ec,ffffff
temporaire=$(mktemp -d)

film() {
  nix run nixpkgs#asciinema-agg -- --quiet --font-dir "$police" --font-family "JetBrains Mono" \
    --font-size 18 --theme "$couleurs" --last-frame-duration 3 "$@"
}
derniere() {
  film "$1" "$temporaire/image.gif"
  nix shell nixpkgs#imagemagick -c magick "$temporaire/image.gif" -coalesce -delete 0--2 "$2"
}

for langue in fr en; do
  demo=public/demos/accueil.cast partage=dist/partage/accueil.png fenetre='Ouvrir'
  if [ "$langue" = en ]; then
    demo=public/demos/en/accueil.cast partage=dist/partage/en/accueil.png fenetre='Open:'
  fi
  install -m644 "$partage" "$images/banner.$langue.png"
  film "$demo" "$images/demo.$langue.gif"
  # La fenêtre d'ouverture, dès qu'elle est affichée.
  sed "/$fenetre/{n;q}" "$demo" > "$temporaire/ouvrir.cast"
  derniere "$temporaire/ouvrir.cast" "$images/open.$langue.png"
  derniere "$demo" "$images/lockdown.$langue.png"
done
