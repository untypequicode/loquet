import type { APIRoute, GetStaticPaths } from "astro";
import { getCollection } from "astro:content";
import { apercu, enPng } from "../../image";
import type { Outil } from "../../outils";

/** L'accueil montre son accroche. */
const accroches: Record<string, string> = {
  index: "Ouvre ton PC à un ami, pas à tout Internet.",
  en: "Open your PC to a friend, not to the whole Internet.",
};

export const getStaticPaths = (async () =>
  (await getCollection("docs"))
    .filter(({ data }) => data.moteur)
    .map(({ id, data }) => ({
      params: { page: id.replace(/(^|\/)index$/, "$1accueil").replace(/^en$/, "en/accueil") },
      props: { titre: accroches[id] ?? data.moteur!.titre, outil: data.outil },
    }))) satisfies GetStaticPaths;

export const GET: APIRoute<{ titre: string; outil?: Outil }> = async ({ props }) => enPng(await apercu(props.titre, props.outil));
