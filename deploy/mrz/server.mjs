import http from "node:http";
import { createWorker, PSM } from "tesseract.js";

const port = Number(process.env.PORT || 8290);
const langPath = process.env.MRZ_LANG_PATH || "/srv/tess";
const maxBytes = 4_000_000;

let worker = null;
let chain = Promise.resolve();

function enqueue(job) {
  const run = chain.then(job, job);
  chain = run.then(() => {}, () => {});
  return run;
}

function imageBuffer(body, type) {
  if (type.startsWith("image/")) return body;
  const raw = JSON.parse(body.toString("utf8"));
  const image = String(raw.image || raw.scan || "");
  const match = image.match(/^data:image\/[a-zA-Z0-9.+-]+;base64,([A-Za-z0-9+/=\s]+)$/);
  if (!match) throw new Error("image");
  return Buffer.from(match[1].replace(/\s/g, ""), "base64");
}

async function read(buffer) {
  try {
    const result = await worker.recognize(buffer);
    const data = (result && result.data) || {};
    const lines = (data.lines || [])
      .filter((line) => line && line.text && String(line.text).trim() && line.bbox)
      .map((line) => ({
        text: String(line.text).trim(),
        x0: line.bbox.x0,
        y0: line.bbox.y0,
        x1: line.bbox.x1,
        y1: line.bbox.y1,
      }));
    return { text: data.text || "", lines };
  } catch {
    return { text: "", lines: [] };
  }
}

const server = http.createServer((req, res) => {
  if (req.method === "GET" && (req.url === "/health" || req.url === "/")) {
    const ok = Boolean(worker);
    res.writeHead(ok ? 200 : 503, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok, service: "sigch-mrz" }));
    return;
  }
  if (req.method !== "POST" || req.url !== "/read") {
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
    return;
  }
  const chunks = [];
  let size = 0;
  req.on("data", (chunk) => {
    size += chunk.length;
    if (size > maxBytes) {
      res.writeHead(413, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "too_large" }));
      req.destroy();
      return;
    }
    chunks.push(chunk);
  });
  req.on("end", () => {
    if (res.writableEnded) return;
    if (!worker) {
      res.writeHead(503, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "starting" }));
      return;
    }
    enqueue(async () => {
      try {
        const type = String(req.headers["content-type"] || "");
        const buffer = imageBuffer(Buffer.concat(chunks), type);
        const found = await read(buffer);
        console.log(`[mrz] ${found.lines.length} zone(s)`);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(found));
      } catch {
        if (!res.writableEnded) {
          res.writeHead(400, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "image" }));
        }
      }
    });
  });
});

const ready = createWorker("eng", 1, {
  langPath,
  gzip: true,
  cachePath: "/tmp/mrz-cache",
  errorHandler: (err) => console.error("[mrz] lecture refusée", err && err.message ? err.message : err),
}).then(async (instance) => {
  await instance.setParameters({
    tessedit_pageseg_mode: PSM.AUTO,
  });
  worker = instance;
  console.log("[mrz] modèle prêt");
});

server.listen(port, "0.0.0.0", () => {
  console.log(`[mrz] en écoute sur 0.0.0.0:${port}`);
});

ready.catch((error) => {
  console.error("[mrz] démarrage impossible", error);
  process.exit(1);
});
