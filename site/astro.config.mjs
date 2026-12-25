import { satteri } from "@astrojs/markdown-satteri";
import sitemap from "@astrojs/sitemap";
import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";
import { adresseAnglaise, adresses } from "./adresses.mjs";
import { outils } from "./src/outils.ts";
import { situations } from "./src/situations.ts";
import { typographie } from "./typographie.mjs";

/** La petite tuile d'une page, dans le menu. */
const pastille = (outil) => {
  const [couleur, trace] = outils[outil];
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="${trace}"/></svg>`;
  return `--c:${couleur};--dessin:url("data:image/svg+xml,${encodeURIComponent(svg)}")`;
};

const depot = "https://github.com/untypequicode/loquet";

// Mesure d'audience, sans cookie. Sans ces deux valeurs, rien n'est ajouté aux pages.
const {
  PUBLIC_UMAMI_URL: umami,
  PUBLIC_UMAMI_ID: umamiId,
  PUBLIC_UMAMI_DOMAINS: umamiDomains,
} = process.env;
const mesure =
  umami && umamiId
    ? [
        {
          tag: "script",
          attrs: {
            defer: true,
            src: `${umami.replace(/\/$/, "")}/script.js`,
            "data-website-id": umamiId,
            "data-do-not-track": "true",
            ...(umamiDomains && { "data-domains": umamiDomains }),
          },
        },
      ]
    : [];

export default defineConfig({
  site: "https://loquet.untypequicode.fr",
  markdown: { processor: satteri({ mdastPlugins: [typographie] }) },
  integrations: [
    // Avant Starlight, dont l'index de recherche doit déjà voir les adresses anglaises.
    adresses(),
    // Celui de Starlight écrit ses fichiers après `adresses()`, avec les adresses françaises.
    sitemap({
      i18n: { defaultLocale: "root", locales: { root: "fr", en: "en" } },
      serialize: (page) => ({
        ...page,
        url: adresseAnglaise(page.url),
        links: page.links?.map((lien) => ({ ...lien, url: adresseAnglaise(lien.url) })),
      }),
    }),
    starlight({
      title: "Loquet",
      description:
        "Décide qui peut joindre quoi sur ton PC Linux, et jusqu'à quand.",
      logo: { light: "./src/assets/loquet.svg", dark: "./src/assets/loquet-jaune.svg", alt: "" },
      favicon: "/favicon.svg",
      routeMiddleware: "./src/referencement.ts",
      defaultLocale: "root",
      locales: { root: { label: "Français", lang: "fr" }, en: { label: "English", lang: "en" } },
      social: [{ icon: "github", label: "Code source sur GitHub", href: depot }],
      head: mesure,
      customCss: [
        "@fontsource-variable/atkinson-hyperlegible-next/wght.css",
        "@fontsource-variable/atkinson-hyperlegible-mono/wght.css",
        "./src/styles/loquet.css",
      ],
      expressiveCode: {
        // Sur un téléphone, une commande passe à la ligne au lieu d’être coupée.
        defaultProps: { wrap: true, overridesByLang: { sh: { frame: "code" } } },
        styleOverrides: { borderRadius: "1rem" },
      },
      components: {
        Hero: "./src/components/Accueil.astro",
        PageTitle: "./src/components/Titre.astro",
        Search: "./src/components/Recherche.astro",
      },
      sidebar: [
        "commencer",
        "installer",
        {
          label: "Comprendre",
          translations: { en: "Understand" },
          items: ["idees", "sens", "liens", "durees", "acces-sensibles", "securite"].map(
            (page) => `comprendre/${page}`,
          ),
        },
        {
          label: "Je veux…",
          translations: { en: "I want to…" },
          items: [
            { slug: "cas", label: "Toutes les situations", translations: { en: "All use cases" } },
            ...situations.map(({ adresse, fr, en, outil }) => ({
              slug: `cas/${adresse}`,
              label: fr.nom,
              translations: { en: en.nom },
              attrs: { class: "avec-tuile", style: pastille(outil) },
            })),
          ],
        },
        "invite",
        "depannage",
        { label: "Référence", translations: { en: "Reference" }, items: ["commandes", "interface", "nixos"] },
      ],
    }),
  ],
});
