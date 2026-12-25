/** Le plan du site, à l'adresse que les moteurs essaient d'abord, avec les deux langues de chaque page. */
import type { APIRoute } from "astro";
import { getCollection } from "astro:content";
import { adressesAnglaises, langueDuFichier } from "../langue";

export const GET: APIRoute = async ({ site }) => {
  const francaises = (await getCollection("docs"))
    .filter(({ id, data }) => data.moteur && langueDuFichier(id) === "fr")
    .map(({ id }) => (id === "index" ? "" : id))
    .sort();
  const adresse = (chemin: string) => new URL(chemin, site).href;
  const lignes = francaises.flatMap((page) => {
    const fr = adresse(page ? `/${page}/` : "/");
    const en = adresse(page ? `/en/${adressesAnglaises[page] ?? page}/` : "/en/");
    const versions = [["fr", fr], ["en", en], ["x-default", en]]
      .map(([code, href]) => `<xhtml:link rel="alternate" hreflang="${code}" href="${href}"/>`)
      .join("");
    return [fr, en].map((loc) => `  <url><loc>${loc}</loc>${versions}</url>`);
  });
  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${lignes.join("\n")}\n</urlset>\n`;
  return new Response(xml, { headers: { "Content-Type": "application/xml; charset=utf-8" } });
};
