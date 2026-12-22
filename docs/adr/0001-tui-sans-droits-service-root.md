# TUI sans droits et service root à la demande, en Rust

Changer le pare-feu et lire les clés privées demande les droits root, mais une interface complète n'a pas à les avoir. L'interface (`loquet`, ratatui) tourne donc sous le compte de l'utilisateur et parle à un petit service root (`loquetd`), démarré à la demande. Rust est retenu pour sa faible consommation de RAM et sa sûreté mémoire dans un programme root.

## Options écartées

- **Go** : bibliothèques WireGuard et Tailscale plus complètes, mais plus gourmand en RAM.
- **Nix et scripts seuls** : suffisants pour les groupes permanents, pas pour les ouvertures temporaires sans recompiler.
- **Un seul binaire lancé avec sudo** : toute l'interface tournerait en root.

## Conséquences

Tout programme du compte utilisateur peut appeler le service. Ouvrir un accès sensible ou ajouter un membre exige donc un mot de passe. Fermer n'en exige jamais.

Ce mot de passe protège des erreurs, pas d'un programme malveillant : un compte membre du groupe `docker` a déjà l'équivalent des droits root.
