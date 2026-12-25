import { docsLoader } from "@astrojs/starlight/loaders";
import { docsSchema } from "@astrojs/starlight/schema";
import { defineCollection } from "astro:content";
import { z } from "astro/zod";
import { nomsDesOutils } from "./outils";

export const collections = {
  docs: defineCollection({
    loader: docsLoader(),
    schema: docsSchema({
      extend: z.object({
        /** La tuile à côté du titre, parmi celles de `outils.ts`. */
        outil: z.enum(nomsDesOutils).optional(),
        /** Ce que montrent un moteur de recherche et un lien partagé, plus précis que le titre. */
        moteur: z.object({ titre: z.string().max(62), description: z.string().min(110).max(170) }).optional(),
      }),
    }),
  }),
};
