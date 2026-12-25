/** Les images que montre un lien partagé, et les icônes, dessinées à la construction du site. */
import { createRequire } from "node:module";
import { readFile } from "node:fs/promises";
import satori from "satori";
import sharp from "sharp";
import logo from "./assets/loquet.svg?raw";
import { outils, type Outil } from "./outils";

const charger = (graisse: number) =>
  readFile(
    createRequire(import.meta.url).resolve(
      `@fontsource/atkinson-hyperlegible-next/files/atkinson-hyperlegible-next-latin-${graisse}-normal.woff`,
    ),
  );
const police = Promise.all(
  ([500, 800] as const).map(async (weight) => ({ name: "Atkinson", weight, style: "normal" as const, data: await charger(weight) })),
);
const enUrl = (svg: string) => `data:image/svg+xml;base64,${Buffer.from(svg).toString("base64")}`;

const boite = (style: object, children: unknown) => ({ type: "div", props: { style: { display: "flex", ...style }, children } });
const dessin = (svg: string, cote: number) => ({ type: "img", props: { src: enUrl(svg), width: cote, height: cote } });

/** 1200 × 630, aux couleurs du site. */
export async function apercu(titre: string, outil?: Outil) {
  const marque = outil
    ? boite(
        { width: 220, height: 220, borderRadius: 60, alignItems: "center", justifyContent: "center", backgroundColor: outils[outil][0], boxShadow: "0 34px 50px -18px rgba(107,66,0,0.55)", transform: "rotate(-6deg)", flexShrink: 0 },
        dessin(
          `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${outils[outil][1]}"/></svg>`,
          120,
        ),
      )
    : dessin(logo, 250);
  const carte = boite(
    {
      width: 1200, height: 630, padding: "72px 80px 60px", boxSizing: "border-box", flexDirection: "column",
      color: "#1c1c1e", backgroundColor: "#ffbb2b", fontFamily: "Atkinson",
      backgroundImage: "radial-gradient(circle at 30% 40%, #ffdc85, #ffbb2b 62%)",
    },
    [
      boite({ alignItems: "center", gap: 60, flexGrow: 1, width: "100%" }, [
        marque,
        boite({ flex: 1, minWidth: 0, textWrap: "balance", fontSize: titre.length > 46 ? 68 : titre.length > 34 ? 76 : 88, fontWeight: 800, lineHeight: 1.06, letterSpacing: -2 }, titre),
      ]),
      boite({ alignItems: "center", gap: 20, fontSize: 34, fontWeight: 500 }, [
        ...(outil ? [dessin(logo, 46)] : []),
        "loquet.untypequicode.fr",
      ]),
    ],
  );
  const svg = await satori(carte as Parameters<typeof satori>[0], { width: 1200, height: 630, fonts: await police });
  return sharp(Buffer.from(svg)).png({ palette: true }).toBuffer();
}

/** Le logo sur fond jaune, avec une marge : un téléphone arrondit lui-même les coins. */
export async function icone(cote: number, marge = 0.17, fond = "#ffc23d") {
  const taille = Math.round(cote * (1 - 2 * marge));
  const image = await sharp(Buffer.from(logo), { density: (72 * taille) / 32 }).resize(taille).png().toBuffer();
  return sharp({ create: { width: cote, height: cote, channels: 4, background: fond } })
    .composite([{ input: image, gravity: "center" }])
    .png()
    .toBuffer();
}

export const enPng = (image: Buffer) => new Response(new Uint8Array(image), { headers: { "Content-Type": "image/png" } });
