# Un lien peut attendre l'autre bout, passer dans un autre, et être démarré par un autre programme

Deux PC reliés directement n'ont pas de serveur au milieu : l'un écoute sur un port (`listenPort`) et retient d'où l'autre l'a joint en dernier. Quand le portable change de réseau, WireGuard suit seul, au plus tard au prochain maintien de connexion (25 s).

**Port d'écoute** : Loquet ne l'ouvre pas dans le pare-feu du système. L'ADR 2 lui interdit d'y toucher en dehors des liens, et il ne peut pas savoir si le port doit être joignable d'Internet ou seulement de la maison.

**À la demande** (`autoStart = false`) : Loquet ne démarre et n'arrête jamais un tel lien, même pour une ouverture. Deux exceptions, que le propriétaire demande : le tunnel complet, et un réseau connu loin duquel le lien démarre (`startAwayFrom`, ADR 10). Un autre programme agit sur `loquet-link-<nom>.service`. Le lien prend alors les ouvertures du moment. Arrêté, il laisse ses adresses au réseau local et `status` n'y voit pas de conflit. Il s'arrête quand même avec le pare-feu : jamais de lien sans filtrage.

**Un lien dans un autre** : l'adresse du serveur d'un lien peut être celle d'un membre d'un autre lien. Elle est refusée si le lien a besoin de ce serveur pour marcher, directement ou à travers d'autres : il passerait dans lui-même. NixOS le refuse à la compilation quand les serveurs sont donnés par leur adresse, `loquetd` à l'ajout. Si une boucle apparaît après coup, par le DNS par exemple, toutes les adresses qui la forment sont désactivées.

**Coupure d'urgence** : elle coupe les membres d'un lien, mais pas le trafic chiffré d'un lien de Mes PC qui y passe. Seul le port du serveur WireGuard, à son adresse, reste alors joignable.

**Marque des échanges** : seuls les échanges acceptés sur un lien y restent liés. Une connexion née sur le réseau local est bloquée quand un lien prend l'adresse de l'autre machine, et reprend quand il s'arrête. Le trafic chiffré d'un lien de Mes PC n'est pas marqué : il peut continuer par un autre tunnel, comme un tunnel complet.

## Limites

- Le trafic chiffré de Mes PC ne passe la coupure que si le serveur est donné par son adresse, et si le lien qui le porte a cette adresse dans un groupe permanent. Un groupe limité, lui, est éteint.
- Après un arrêt complet du pare-feu, un lien à la demande attend qu'on le redémarre, sauf s'il a un réseau connu. Un redémarrage ou un rechargement du pare-feu ne change rien pour lui.
