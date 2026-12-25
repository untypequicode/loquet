/** Une espace insécable avant « : ; ? ! » et dans les guillemets : la ponctuation reste avec son mot. */
export const typographie = {
  name: "typographie",
  text(noeud, ctx) {
    const value = noeud.value
      .replace(/ ([:;?!»])/g, " $1")
      .replace(/« /g, "« ");
    if (value !== noeud.value) ctx.replaceNode(noeud, { type: "text", value });
  },
};
