import { copyFile, mkdir, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = path.join(root, "public", "tess");
await mkdir(out, { recursive: true });

const copies = [
  ["node_modules/tesseract.js/dist/worker.min.js", "worker.min.js"],
  ["node_modules/tesseract.js-core/tesseract-core-lstm.wasm.js", "tesseract-core-lstm.wasm.js"],
  ["node_modules/tesseract.js-core/tesseract-core-simd-lstm.wasm.js", "tesseract-core-simd-lstm.wasm.js"],
  ["node_modules/tesseract.js-core/tesseract-core-relaxedsimd-lstm.wasm.js", "tesseract-core-relaxedsimd-lstm.wasm.js"],
];

for (const [from, name] of copies) {
  await copyFile(path.join(root, from), path.join(out, name));
}

const model = path.join(out, "eng.traineddata.gz");
let have = false;
try {
  const info = await stat(model);
  have = info.size > 1_000_000;
} catch { /* absent */ }

if (!have) {
  const url = "https://cdn.jsdelivr.net/npm/@tesseract.js-data/eng/4.0.0_best_int/eng.traineddata.gz";
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Modèle OCR introuvable (${res.status})`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf[0] !== 0x1f || buf[1] !== 0x8b) throw new Error("Modèle OCR invalide");
  await writeFile(model, buf);
}

console.log("[tess] lecteur MRZ prêt dans public/tess");
