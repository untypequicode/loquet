/** Le plan du site pour les assistants : https://llmstxt.org */
import type { APIRoute } from "astro";
import { getCollection } from "astro:content";
import { langueDuFichier } from "../langue";

export const GET: APIRoute = async ({ site }) => {
  const pages = (await getCollection("docs")).filter(({ id, data }) => id !== "index" && id !== "en" && data.moteur);
  const lignes = (langue: "fr" | "en") =>
    pages
      .filter(({ id }) => langueDuFichier(id) === langue)
      .sort((a, b) => a.id.localeCompare(b.id))
      .map(({ id, data }) => `- [${data.moteur!.titre}](${new URL(`/${id}/`, site).href}): ${data.moteur!.description}`)
      .join("\n");
  return new Response(
    `# Loquet\n\n> Free software (GPL-3.0) for NixOS that decides who can reach which port of your PC, over WireGuard or Tailscale, and until when. Documentation in English and French.\n\nSource code: https://github.com/untypequicode/loquet\n\n## English\n\n${lignes("en")}\n\n## Français\n\n${lignes("fr")}\n`,
    { headers: { "Content-Type": "text/plain; charset=utf-8" } },
  );
};
