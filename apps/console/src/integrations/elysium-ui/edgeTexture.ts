import { createLiquidGlassDisplacementMapURL } from "@elysium/ui";

const textures = new Map<string, string>();
const maxSamples = 8192;
const maxTextures = 48;

// Sample only the smooth offset field. The SVG filter still samples the
// backdrop at its display resolution. A new surface gets its map before paint.
export function edgeTexture(width: number, height: number, radius: number) {
  const ratio = Math.min(1, Math.sqrt(maxSamples / (width * height)));
  const w = Math.max(1, Math.floor(width * ratio));
  const h = Math.max(1, Math.floor(height * ratio));
  const maxRadius = Math.min(w, h) / 2;
  // Rounding at a capsule's maximum radius can push the scaled value past the limit.
  const r = Math.min(maxRadius, radius * Math.min(w / width, h / height));
  const edgeWidth = Math.min(Math.max(r * .96, .5), maxRadius);
  const strength = Math.min(1, 1.6 * radius * .96 / (Math.PI * 48));
  const interiorStrength = Math.min(.28, Math.min(width, height) / 240);
  // Reuse nearby geometries to avoid encoding a new image for each small resize.
  const key = [w, h, r, strength, interiorStrength].map((value, index) => value.toFixed(index === 2 ? 1 : 2)).join("/");
  const cached = textures.get(key);
  if (cached) return cached;

  const url = createLiquidGlassDisplacementMapURL({ width: w, height: h, cornerRadius: r, edgeWidth, strength, interiorStrength, waves: 1 });
  if (textures.size >= maxTextures) textures.delete(textures.keys().next().value!);
  textures.set(key, url);
  return url;
}
