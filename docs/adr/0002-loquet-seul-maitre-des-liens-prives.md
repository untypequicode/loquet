# Loquet décide seul du trafic des liens privés, et seulement sur son PC

Sur WireGuard et Tailscale, tout est bloqué sauf ce que Loquet autorise, y compris si `loquetd` est en panne. Les règles NixOS qui ouvraient ces interfaces (`trustedInterfaces`, `extraInputRules`) doivent disparaître : deux sources de règles rendraient impossible de dire avec certitude qui peut entrer. Loquet ne touche pas au reste du pare-feu, sauf pendant un tunnel complet, que le propriétaire demande : il bloque alors ce qui passerait à côté (ADR 10).

Chaque Loquet protège uniquement son propre PC. Il ne suppose pas que les autres appareils ont Loquet, et un simple client WireGuard peut donc être membre d'un groupe.

## Conséquences

Une panne ou une mauvaise configuration coupe les groupes limités au lieu de les ouvrir. Retirer un membre ici ne le retire pas du serveur WireGuard : l'admin doit y supprimer sa config.

Le blocage couvre aussi le trafic que ce PC transmettrait plus loin. Un port publié par Docker suit les mêmes autorisations que les autres, et le réseau local reste hors d'atteinte des membres.
