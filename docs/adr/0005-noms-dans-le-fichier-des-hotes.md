# Les noms simples sont dans un fichier des hôtes que Loquet réécrit

Sur NixOS, `/etc/hosts` est fixé à la compilation. Le module en fait un lien vers `/var/lib/loquet-names/hosts`. `loquetd` réécrit ce fichier à chaque changement : les hôtes déclarés dans NixOS d'abord, puis une ligne par nom de Loquet. Un service (`loquet-hosts`) fait de même au démarrage et quand la configuration change.

L'essai (#3) a comparé quatre mécanismes. C'est le seul qui marche avec un DNS chiffré strict dans le navigateur. Il fonctionne avec ou sans systemd-resolved, et rien n'a besoin de rester allumé.

## Options écartées

- **Enregistrements statiques de systemd-resolved** : rien sans resolved, ni avec un DNS chiffré strict.
- **Module NSS maison** : ne marche pas avec un DNS chiffré strict.
- **Petit serveur DNS** : de même, et il doit tourner en permanence.

## Quel nom, et pour qui

- Un nom de Loquet est libre, un nom d'hôte ne l'est pas. Loquet retire les accents, met en minuscules et remplace le reste par des tirets : « PC d'Éloïse » devient `pc-d-eloise`. Seul ce résultat est écrit dans le fichier. Un nom sans équivalent, ou qu'un navigateur lirait comme une adresse (`1234`), est refusé.
- Un nom déjà pris est refusé à l'ajout. S'il est pris après coup par la configuration, l'hôte déclaré l'emporte. Entre deux noms de Loquet, aucun ne marche : mener chez quelqu'un d'autre serait pire que ne mener nulle part. `status` dit pourquoi.
- Le premier appareil d'un membre est son appareil principal jusqu'à ce que le propriétaire en choisisse un autre. Si l'appareil principal est retiré et qu'il en reste plusieurs, le nom du membre ne mène nulle part en attendant un choix.
- Loquet nomme les appareils de Mes PC déclarés dans NixOS, et leur nom l'emporte sur celui d'un membre.
- Tailscale nomme déjà les autres appareils de Mes PC (MagicDNS). Loquet ne les nomme pas une deuxième fois, car deux sources pourraient se contredire, mais aucun membre ne peut prendre leur nom.
- Un nom ne dit rien de l'accès : il existe aussi quand le groupe est éteint. Une adresse désactivée par un conflit n'est pas nommée.

## Limites

- **Navigateur ouvert** : il garde l'ancienne adresse environ une minute.
- **DNS chiffré strict** : un nom ajouté pendant que le navigateur est ouvert n'est vu qu'après l'avoir relancé. D'ici là, Firefox envoie ce nom au fournisseur DNS.
- **Adresse partagée, avec resolved** : si une adresse est aussi celle d'un hôte déclaré, le nom de Loquet mène aussi aux autres adresses de cet hôte. `status` le signale.
- **Noms du réseau local** : un nom de Loquet cache le même nom court donné par le DNS de la box, que Loquet ne connaît pas.
- **Mes PC** : leurs noms suivent les limites de MagicDNS, donc ne marchent pas avec un DNS chiffré strict.
- **Fichier absent** : `localhost`, le nom du PC et les noms publics marchent encore, mais pas les hôtes déclarés. `loquet-hosts` le recrée au démarrage.
