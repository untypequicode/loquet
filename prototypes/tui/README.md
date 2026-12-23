# Maquette du TUI (jetable)

Question posée par #4 : l'écran et les touches prévus conviennent-ils au propriétaire ?
Tout est faux et en mémoire : rien n'est ouvert ni coupé. À ne jamais fusionner.

    nix run .#tui-mockup
    nix run "git+ssh://git@github.com/untypequicode/loquet?ref=proto/tui#tui-mockup"

Le mot de passe de la maquette est `loquet`. `T` avance l'heure de 10 minutes, pour voir une
ouverture se terminer. `--panique` plante exprès, pour vérifier que le terminal est rendu.
