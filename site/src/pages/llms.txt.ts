/** Le plan du site pour les assistants : https://llmstxt.org */
import type { APIRoute } from "astro";
import { getCollection } from "astro:content";

export const GET: APIRoute = async ({ site }) => {
  const pages = (await getCollection("docs")).filter(({ id, data }) => id !== "index" && data.moteur);
  const lignes = pages
    .sort((a, b) => a.id.localeCompare(b.id))
    .map(({ id, data }) => `- [${data.moteur!.titre}](${new URL(`/${id}/`, site).href}): ${data.moteur!.description}`);
  return new Response(
    `# Loquet\n\n> Logiciel libre (GPL-3.0) pour NixOS : décide qui peut joindre quel port de ton PC, par WireGuard ou Tailscale, et jusqu'à quand. Documentation en français.\n\nCode source : https://github.com/untypequicode/loquet\n\n## Pages\n\n${lignes.join("\n")}\n`,
    { headers: { "Content-Type": "text/plain; charset=utf-8" } },
  );
};
