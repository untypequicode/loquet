/** Ce que lisent les moteurs de recherche et les aperçus de liens, ajouté à chaque page. */
import { defineRouteMiddleware, type StarlightRouteData } from "@astrojs/starlight/route-data";
import { adressesAnglaises, langueDuFichier, prefixe } from "./langue";

const depot = "https://github.com/untypequicode/loquet";
const auteur = { "@type": "Organization", name: "untypequicode", url: "https://github.com/untypequicode" };

type Balise = StarlightRouteData["head"][number];

/** Remplace la balise du même genre, ou l'ajoute. */
function poser(head: Balise[], balise: Balise) {
  const { name, property, rel } = (balise.attrs ?? {}) as Record<string, string>;
  const i = head.findIndex(
    ({ tag, attrs }) =>
      tag === balise.tag &&
      (tag === "title" ||
        (name && attrs?.name === name) ||
        (property && attrs?.property === property) ||
        (rel && attrs?.rel === rel)),
  );
  if (i < 0) head.push(balise);
  else head[i] = balise;
}

/** Les questions d'une page, telles qu'elles y sont écrites : un titre `###`, puis sa réponse. */
function questions(texte: string) {
  return [...texte.matchAll(/^### (.+)\n\n([\s\S]*?)(?=\n#{2,3} |$(?![\s\S]))/gm)].map(([, question, reponse]) => ({
    "@type": "Question",
    name: question,
    acceptedAnswer: { "@type": "Answer", text: reponse!.replace(/\[([^\]]+)\]\([^)]+\)|[`*]/g, "$1").trim() },
  }));
}

export const onRequest = defineRouteMiddleware(({ locals, site, url }) => {
  const { entry, head } = locals.starlightRoute;
  const langue = langueDuFichier(entry.id);
  const anglais = langue === "en";
  const { title, moteur } = entry.data;
  if (entry.id.endsWith("404") || !moteur) {
    poser(head, { tag: "meta", attrs: { name: "robots", content: "noindex" } });
    return;
  }
  // Le chemin commun aux deux langues : vide pour l'accueil.
  const page = entry.id.replace(/^en(\/|$)/, "").replace(/(^|\/)index$/, "");
  const accueil = page === "";
  const adresse = new URL(url.pathname, site).href;
  const racine = new URL(`${prefixe(langue)}/`, site).href;
  const image = new URL(`/partage${prefixe(langue)}/${accueil ? "accueil" : page}.png`, site).href;
  const nom = accueil ? moteur.titre : `${moteur.titre} | Loquet`;

  poser(head, { tag: "title", content: nom });
  const metas: [genre: "name" | "property", cle: string, valeur: string][] = [
    ["name", "description", moteur.description],
    ["name", "robots", "index, follow, max-image-preview:large, max-snippet:-1"],
    ["name", "author", "untypequicode"],
    ["name", "theme-color", "#ffbb2b"],
    ["property", "og:title", moteur.titre],
    ["property", "og:description", moteur.description],
    ["property", "og:type", accueil ? "website" : "article"],
    ["property", "og:locale", anglais ? "en_US" : "fr_FR"],
    ["property", "og:locale:alternate", anglais ? "fr_FR" : "en_US"],
    ["property", "og:image", image],
    ["property", "og:image:type", "image/png"],
    ["property", "og:image:width", "1200"],
    ["property", "og:image:height", "630"],
    ["property", "og:image:alt", moteur.titre],
    ["name", "twitter:title", moteur.titre],
    ["name", "twitter:description", moteur.description],
    ["name", "twitter:image", image],
    ["name", "twitter:image:alt", moteur.titre],
  ];
  for (const [genre, cle, content] of metas) poser(head, { tag: "meta", attrs: { [genre]: cle, content } });
  // Les deux versions se désignent l'une l'autre. L'adresse anglaise est ici la définitive.
  const versions = { fr: accueil ? "/" : `/${page}/`, en: accueil ? "/en/" : `/en/${adressesAnglaises[page] ?? page}/` };
  for (let i = head.length - 1; i >= 0; i--) if (head[i]!.attrs?.hreflang) head.splice(i, 1);
  for (const [code, chemin] of [["fr", versions.fr], ["en", versions.en], ["x-default", versions.en]] as const) {
    head.push({ tag: "link", attrs: { rel: "alternate", hreflang: code, href: new URL(chemin, site).href } });
  }
  head.push(
    { tag: "link", attrs: { rel: "icon", href: "/favicon.ico", sizes: "48x48" } },
    { tag: "link", attrs: { rel: "apple-touch-icon", href: "/apple-touch-icon.png" } },
    { tag: "link", attrs: { rel: "manifest", href: "/manifest.webmanifest" } },
  );

  const siteWeb = { "@type": "WebSite", "@id": `${racine}#site`, name: "Loquet", url: racine, inLanguage: langue };
  const logiciel = {
    "@type": "SoftwareApplication",
    "@id": `${racine}#logiciel`,
    name: "Loquet",
    url: racine,
    applicationCategory: "SecurityApplication",
    operatingSystem: "NixOS",
    offers: { "@type": "Offer", price: 0, priceCurrency: "EUR" },
    license: "https://www.gnu.org/licenses/gpl-3.0.html",
    isAccessibleForFree: true,
    sameAs: depot,
    author: auteur,
  };
  const graphe: object[] = [siteWeb];
  if (accueil) {
    graphe.push({ ...logiciel, description: moteur.description, image });
  } else {
    // « Je veux… », dans le menu, mène à la liste des cas.
    const cas = page.startsWith("cas/");
    const chemin = [
      { name: "Loquet", item: racine },
      ...(cas ? [{ name: anglais ? "Use cases" : "Situations", item: new URL(`${prefixe(langue)}/cas/`, site).href }] : []),
      { name: title, item: adresse },
    ];
    graphe.push(
      {
        "@type": "TechArticle",
        headline: moteur.titre,
        description: moteur.description,
        url: adresse,
        mainEntityOfPage: adresse,
        image,
        inLanguage: langue,
        isPartOf: { "@id": siteWeb["@id"] },
        about: { "@type": "SoftwareApplication", name: "Loquet", url: racine, operatingSystem: "NixOS", applicationCategory: "SecurityApplication" },
        author: auteur,
        publisher: auteur,
      },
      {
        "@type": "BreadcrumbList",
        itemListElement: chemin.map((etape, i) => ({ "@type": "ListItem", position: i + 1, ...etape })),
      },
    );
    const faq = page === "invite" ? questions(entry.body ?? "") : [];
    if (faq.length) graphe.push({ "@type": "FAQPage", mainEntity: faq });
  }
  head.push({
    tag: "script",
    attrs: { type: "application/ld+json" },
    content: JSON.stringify({ "@context": "https://schema.org", "@graph": graphe }).replaceAll("<", "\\u003c"),
  });
});
