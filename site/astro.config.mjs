import { satteri } from "@astrojs/markdown-satteri";
import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";
import { typographie } from "./typographie.mjs";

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
    starlight({
      title: "Loquet",
      description:
        "Décide qui peut joindre quoi sur ton PC NixOS, et jusqu'à quand.",
      logo: { light: "./src/assets/loquet.svg", dark: "./src/assets/loquet-jaune.svg", alt: "" },
      favicon: "/favicon.svg",
      // L'anglais viendra sous /en/, sans changer les adresses françaises.
      defaultLocale: "root",
      locales: { root: { label: "Français", lang: "fr" } },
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
        styleOverrides: { borderRadius: "0.5rem" },
      },
      components: { Hero: "./src/components/Accueil.astro" },
      sidebar: [
        { slug: "commencer" },
        { label: "Je veux…", items: [{ slug: "cas/montrer-mon-site" }] },
      ],
    }),
  ],
});
