# L'application Android participe, et n'administre rien

`loquet relay phone` (ADR 13) et la page des membres (ADR 14) suffisent à un téléphone, avec l'application WireGuard et un navigateur. L'application Loquet réunit les deux : scanner le QR code, se connecter, voir ce qui est ouvert et le temps qui reste, l'ouvrir en un appui.

Elle ne crée ni groupe, ni autorisation, et n'ouvre rien vers le téléphone.

## Peu de code à nous

- **Le tunnel** est la bibliothèque officielle de WireGuard pour Android, sans droits root.
- **Le QR code** est lu par ZXing, sur le téléphone, sans les services de Google.
- **Ce qui est ouvert** vient de `/loquet.json`, que sert déjà ce PC. L'application n'a pas de protocole à elle.

Le format reste celui de WireGuard. Une première ligne en commentaire, `# Loquet = <nom> <page>`, donne le nom de ce PC et l'adresse de sa page. L'application WireGuard l'ignore, donc le même QR code sert aux deux.

## Un QR code ne peut pas détourner le téléphone

Une config WireGuard peut faire passer tout Internet par un inconnu, ou changer le DNS. L'application n'accepte donc que la forme que Loquet écrit : deux adresses au plus, celle du relais et celle du PC, dans le même réseau privé que l'adresse donnée au téléphone, et aucun DNS. Elle refuse aussi de se connecter si l'une d'elles est sur le réseau local où est le téléphone à ce moment. Elle ne remplace pas l'application WireGuard pour un vrai VPN.

Ce que dit un PC n'est que du texte. Un lien n'est gardé que s'il mène à ce même PC, en HTTP ou en HTTPS.

## La clé

Elle est dans le dossier privé de l'application, hors des sauvegardes d'Android. Retirer un PC l'efface.

## Options écartées

- **Répondre à une invitation (ADR 9)** : le téléphone garderait sa clé pour lui, mais il faudrait refaire ici le protocole du relais et son chiffrement.
- **Réutiliser le code Rust** : il n'en resterait presque rien d'utile.
- **Surveiller en arrière-plan, pour prévenir d'une ouverture** : la batterie le paierait. L'application ne demande rien quand elle n'est pas à l'écran.

## Limites

- Android n'a qu'un VPN actif à la fois : un seul PC, et ni Tailscale ni un autre VPN en même temps.
- Jamais en VPN permanent. GrapheneOS active ce mode, et le blocage de tout ce qui n'y passe pas, dès qu'un VPN est accepté : Internet était coupé à la déconnexion. L'application déclare donc qu'elle ne le gère pas.
- Le réseau local n'est vérifié qu'à la connexion, pas quand le téléphone en change ensuite.
- Un groupe fermé et un PC éteint se ressemblent, exprès : la page se tait dans les deux cas.
- Les APK sont signés par la CI, dans une étape à part que seule `main` peut lancer. La clé est un secret de GitHub : qui contrôle le dépôt peut publier une fausse mise à jour. Il faut aussi en garder une copie, car Android refuse une mise à jour signée par une autre.
