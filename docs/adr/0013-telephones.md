# Un téléphone reçoit toute sa config d'un coup, par un QR code

Quelqu'un qui n'a que son téléphone peut déjà participer avec l'application WireGuard, mais sa config s'écrivait à la main, des deux côtés et sur le relais. `loquet relay phone <membre>` fait les trois, et montre un QR code à scanner avec cette application. Le téléphone est un **Appareil** du **Membre**, avec les mêmes accès que les autres : si son groupe est ouvert, le téléphone y entre tout de suite.

Cela vaut pour tout ce qui a WireGuard sans Loquet, comme une tablette ou un PC sous Windows. Quand la sortie n'est pas un terminal, la commande y écrit la config à la place du QR code.

## Pourquoi pas une invitation

Une invitation (ADR 9) demande au téléphone de répondre au relais, donc d'avoir Loquet. Ici, ce PC crée la clé du téléphone, et la présente lui-même au relais. Le relais ne l'accepte que d'un PC qui l'administre, et seulement si cette clé lui est inconnue : personne ne peut se relier ainsi à un PC qui n'a rien demandé.

## Où passe la clé privée

`loquet` la crée, sans droits, et ne donne que sa partie publique à `loquetd` et au relais. Elle n'est écrite nulle part. Le QR code s'affiche sur un écran à part, qui ne reste pas dans l'historique du terminal.

Celui qui la voit peut se faire passer pour ce téléphone : c'est ce que donne le code, ni plus, ni moins. Le propriétaire de ce PC pourrait la garder, mais elle ne mène qu'à lui.

## Ce que le téléphone joint

Ce PC, et rien d'autre. Le relais y est seulement un pair de plus, pour la session (ADR 8). Le reste du trafic du téléphone ne passe pas par là.

Ajouter un téléphone demande le mot de passe, comme inviter. Si le groupe ouvre un accès sensible à ce moment, il est refusé.

## Options écartées

- **Le téléphone crée sa clé** : il faudrait la recopier à la main vers ce PC, ou une application à nous.
- **Garder la config, pour remontrer le QR code** : une clé de plus sur le disque. Retirer l'appareil et recommencer coûte aussi peu.
- **Sans relais** : le serveur d'un autre lien n'est pas à Loquet, qui ne peut pas y ajouter une clé. Si le serveur a déjà donné un fichier au téléphone, voir l'ADR 18.

## Limites

- Le relais doit être au moins celui de la version 1.2.0. Un plus ancien ne répond pas, et rien n'est ajouté.
- Le téléphone n'a pas les noms de Loquet : il joint ce PC par son adresse. La page des membres (ADR 14) lui évite de la taper.
- Pour joindre deux PC, il lui faut deux configs. Android n'en active qu'une à la fois, et aucun autre VPN en même temps.
