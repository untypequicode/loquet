/** Pour les moteurs et les navigateurs qui ne lisent pas le SVG : un PNG de 48 px dans un fichier ICO. */
import { icone } from "../image";

export const GET = async () => {
  const png = await icone(48, 0.08);
  const entete = Buffer.alloc(22);
  entete.writeUInt16LE(1, 2); // une icône
  entete.writeUInt16LE(1, 4); // une seule image
  entete.writeUInt8(48, 6);
  entete.writeUInt8(48, 7);
  entete.writeUInt16LE(1, 10);
  entete.writeUInt16LE(32, 12);
  entete.writeUInt32LE(png.length, 14);
  entete.writeUInt32LE(22, 18);
  return new Response(new Uint8Array(Buffer.concat([entete, png])), { headers: { "Content-Type": "image/x-icon" } });
};
