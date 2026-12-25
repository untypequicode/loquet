import type { APIRoute } from "astro";
import { enPng, icone } from "../image";

export const getStaticPaths = () => [192, 512].map((cote) => ({ params: { cote: String(cote) }, props: { cote } }));

export const GET: APIRoute<{ cote: number }> = async ({ props }) => enPng(await icone(props.cote));
