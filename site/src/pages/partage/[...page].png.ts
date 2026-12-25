import type { APIRoute, GetStaticPaths } from "astro";
import { getCollection } from "astro:content";
import { apercu, enPng } from "../../image";
import type { Outil } from "../../outils";

export const getStaticPaths = (async () =>
  (await getCollection("docs"))
    .filter(({ data }) => data.moteur)
    .map(({ id, data }) => ({
      params: { page: id === "index" ? "accueil" : id },
      props: { titre: id === "index" ? "Ouvre ton PC à un ami, pas à tout Internet." : data.moteur!.titre, outil: data.outil },
    }))) satisfies GetStaticPaths;

export const GET: APIRoute<{ titre: string; outil?: Outil }> = async ({ props }) => enPng(await apercu(props.titre, props.outil));
