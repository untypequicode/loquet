# Le site de Loquet

Documentation publique, pour quelqu'un qui découvre Loquet et ne connaît pas les réseaux. Astro 7 et Starlight, en français à la racine et en anglais sous `/en/`.

## Tout changement visible de Loquet se documente

Avant de finir un changement dans `src/`, `nix/`, `relay/` ou `android/` qu'un utilisateur peut voir (commande, option, message, limite, valeur par défaut) :

1. Cherche dans `src/content/docs/` les pages qui parlent de ce comportement, et corrige-les. S'il est nouveau, ajoute-le à la page du cas concret qui s'en sert, ou écris cette page.
2. Reporte la commande dans `../nix/tests/docs.nix`, qui joue celles du site dans des machines virtuelles.
3. Si ce changement n'a pas besoin de documentation, dis pourquoi dans la PR.

## Écrire une page

- Aucune commande ni aucun résultat sans l'avoir vu dans `docs.nix` ou un autre test de `nix/tests/`. Le résultat est montré par `<Sortie nom="…" />`, pas recopié.
- Une page de cas répond toujours à : qui peut entrer, que peut-il joindre, dans quel sens, jusqu'à quand, comment vérifier, comment annuler, et que faire si ça ne marche pas.
- Les mots sont ceux de `../GLOSSARY.md`. Une phrase explique un terme la première fois.
- Exemples inventés seulement : alice (le lecteur), bob, chloé, et des adresses de test. Jamais une clé, une adresse ou un nom réels.
- La page reste complète sans la démo.
- Chaque page a un bloc `moteur` : le titre et la description que montrent les moteurs de recherche et les liens partagés. Écris-y les mots que quelqu'un chercherait. L'image de partage en est faite toute seule.
- Une nouvelle page de cas s'ajoute à `src/situations.ts` : le menu, l'accueil et la grille suivent. Sa tuile vient de `src/outils.ts`.
- **Les deux langues changent ensemble** : chaque page de `src/content/docs/` a sa version dans `src/content/docs/en/`, au même chemin. `src/langue.ts` donne son adresse anglaise, et le texte des composants est dans leurs objets `fr` et `en`. En anglais, les exemples ont d'autres noms, listés dans `docs.nix`.
- Toute commande de `loquet --help` est dans `commandes.mdx` : `docs.nix` le vérifie.

## Schémas et démos

- Un accès se montre avec `Passage.astro` : ton PC à gauche, les autres à droite, le logo au milieu, vert si ça passe, et toujours un mot sur le trait.
- Le logo qui bouge est `Barillet.astro` : `ferme`, `ouvert` ou `coupe`. Il dit toujours un vrai état, il ne décore pas.
- Les réponses du schéma de l'accueil sont dans `src/data/simulateur.json`. `docs.nix` les compare à celles de `loquet check`.
- L’ouverture de l’accueil est `Scene.astro`, sans bibliothèque : tout y dépend de l’avancement du défilement, entre 0 et 1. Vérifie-la aussi sur téléphone et avec `prefers-reduced-motion`.
- `Visite.astro` mène la démo de l'accueil au défilement. Elle retrouve ses moments dans l'enregistrement : garde les textes qu'elle cherche, comme « Ouvrir : ».
- Les démos et les résultats montrés par `Sortie.astro` viennent de `docs.nix`, jamais écrits à la main. Pour les refaire :

  ```sh
  ./recolter.sh    # dans les deux langues, une vingtaine de minutes, puis relis le diff
  ```
- Les images des README en sont tirées : `./images-readme.sh`, après `pnpm build`.

## Lancer

```sh
nix develop ..#site -c pnpm install
nix develop ..#site -c pnpm dev      # http://localhost:4321
nix develop ..#site -c pnpm build    # vérifie aussi les types
docker compose up -d --build         # l'image finale, http://localhost:8080
```
