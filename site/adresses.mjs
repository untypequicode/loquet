/**
 * Donne leurs adresses anglaises aux pages de /en/, une fois le site construit et avant l'index de
 * recherche. Voir `src/langue.ts`.
 */
import { mkdir, readdir, readFile, rename, rmdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { adressesAnglaises } from "./src/langue.ts";

// Les plus longues d'abord : `cas/tailscale` avant `cas`.
const paires = Object.entries(adressesAnglaises)
  .filter(([fr, en]) => fr !== en)
  .sort(([a], [b]) => b.length - a.length);
const motif = new RegExp(`(/en/)(${paires.map(([fr]) => fr).join("|")})(?=[/".#?<)\\\\]|\\s|$)`, "g");
const anglaises = Object.fromEntries(paires);

/** L'adresse publiée d'une page de /en/. */
export const adresseAnglaise = (texte) =>
  texte.replace(motif, (_, en, page) => en + anglaises[page]);

export const adresses = () => ({
  name: "adresses-anglaises",
  hooks: {
    "astro:build:done": async ({ dir }) => {
      const racine = fileURLToPath(dir);
      const fichiers = await readdir(racine, { recursive: true });
      for (const fichier of fichiers.filter((f) => /\.(html|xml|txt|js|webmanifest)$/.test(f))) {
        const texte = await readFile(racine + fichier, "utf8");
        const nouveau = adresseAnglaise(texte);
        if (nouveau !== texte) await writeFile(racine + fichier, nouveau);
      }
      const deplacer = async (de, vers) => {
        await mkdir(dirname(racine + vers), { recursive: true });
        await rename(racine + de, racine + vers).catch((erreur) => {
          if (erreur.code !== "ENOENT") throw erreur;
        });
      };
      for (const [fr, en] of paires) {
        await mkdir(`${racine}en/${en}`, { recursive: true });
        await deplacer(`en/${fr}/index.html`, `en/${en}/index.html`);
        await deplacer(`partage/en/${fr}.png`, `partage/en/${en}.png`);
      }
      // Les anciens dossiers, du plus profond au plus haut. `rmdir` refuse un dossier qui contient encore quelque chose.
      for (const [fr] of [...paires, ["comprendre"], ["cas"]]) {
        for (const base of ["en", "partage/en"]) await rmdir(`${racine}${base}/${fr}`).catch(() => {});
      }
    },
  },
});
