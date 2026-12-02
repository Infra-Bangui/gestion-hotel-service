import { parseMRZ } from "@/lib/mrz";

type OcrSource = CanvasImageSource & {
  videoWidth?: number;
  videoHeight?: number;
  naturalWidth?: number;
  naturalHeight?: number;
  width?: number;
  height?: number;
};

type OcrWorker = {
  recognize: (image: HTMLCanvasElement) => Promise<{ data: { text: string } }>;
  setParameters: (params: Record<string, string>) => Promise<unknown>;
};

let pending: Promise<OcrWorker> | null = null;

function sizeOf(source: OcrSource): { w: number; h: number } {
  const w = source.videoWidth || source.naturalWidth || source.width || 0;
  const h = source.videoHeight || source.naturalHeight || source.height || 0;
  return { w, h };
}

function band(source: CanvasImageSource, w: number, h: number, yRatio: number): HTMLCanvasElement {
  const y = Math.floor(h * yRatio);
  const sh = Math.max(1, h - y);
  const scale = Math.min(2, 1280 / w);
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(w * scale));
  canvas.height = Math.max(1, Math.round(sh * scale));
  const ctx = canvas.getContext("2d");
  if (!ctx) return canvas;
  ctx.filter = "grayscale(1) contrast(1.4)";
  ctx.drawImage(source, 0, y, w, sh, 0, 0, canvas.width, canvas.height);
  return canvas;
}

async function makeWorker(): Promise<OcrWorker> {
  const { createWorker, PSM } = await import("tesseract.js");
  const worker = await createWorker("eng", 1, {
    workerPath: "/tess/worker.min.js",
    corePath: "/tess",
    langPath: "/tess",
    workerBlobURL: false,
    gzip: true,
  });
  await worker.setParameters({
    tessedit_char_whitelist: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<",
    tessedit_pageseg_mode: PSM.SINGLE_BLOCK,
  });
  return worker as OcrWorker;
}

export function preloadMrzReader(): void {
  if (typeof window === "undefined" || pending) return;
  const job = makeWorker();
  pending = job;
  job.catch(() => {
    if (pending === job) pending = null;
  });
}

async function readOnServer(canvas: HTMLCanvasElement, strict: boolean): Promise<string | null> {
  const image = canvas.toDataURL("image/jpeg", 0.82);
  const ctrl = new AbortController();
  const timer = window.setTimeout(() => ctrl.abort(), strict ? 7000 : 12000);
  try {
    const res = await fetch("/api/mrz", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ image }),
      signal: ctrl.signal,
    });
    if (!res.ok) return null;
    const data = await res.json();
    const text = String(data.text || "");
    return parseMRZ(text, { requireCheck: strict }) ? text : null;
  } catch {
    return null;
  } finally {
    window.clearTimeout(timer);
  }
}

/** Relit la bande MRZ sur une image ou une image de la caméra. Le serveur Proxmox lit en premier. */
export async function readMrzFromSource(source: OcrSource, mode: "live" | "still"): Promise<string | null> {
  const { w, h } = sizeOf(source);
  if (!w || !h) return null;
  const ratios = mode === "live" ? [0.56] : [0.5, 0];
  const strict = mode === "live";
  for (const y of ratios) {
    const text = await readOnServer(band(source, w, h, y), strict);
    if (text) return text;
  }
  if (!pending) preloadMrzReader();
  const worker = await pending;
  if (!worker) return null;
  const passes: boolean[] = mode === "live" ? [true] : [true, false];
  for (const check of passes) {
    for (const y of ratios) {
      const result = await worker.recognize(band(source, w, h, y));
      const text = result?.data?.text || "";
      if (parseMRZ(text, { requireCheck: check })) return text;
    }
  }
  return null;
}
