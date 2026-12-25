export const GET = () =>
  Response.json({
    name: "Loquet",
    short_name: "Loquet",
    description: "La documentation de Loquet : ouvre ton PC à un ami, pas à tout Internet.",
    lang: "fr",
    start_url: "/",
    display: "browser",
    background_color: "#ffc23d",
    theme_color: "#ffbb2b",
    icons: [192, 512].map((cote) => ({ src: `/icone-${cote}.png`, sizes: `${cote}x${cote}`, type: "image/png", purpose: "any maskable" })),
  });
