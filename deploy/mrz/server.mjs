import http from "node:http";
import sharp from "sharp";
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

const MRZ_WHITELIST = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<";

function cleanMrz(text) {
  return String(text || "").toUpperCase().replace(/[^A-Z0-9<]/g, "");
}

function mrzLike(text) {
  const raw = String(text || "").toUpperCase().replace(/\s/g, "");
  const cleaned = cleanMrz(raw);
  if (cleaned.length < 22 || raw.length < 22) return false;
  return cleaned.length / raw.length >= 0.7;
}

function lineQuality(text) {
  const cleaned = cleanMrz(text);
  if (cleaned.length < 22) return 0;
  const distance = Math.min(...[30, 36, 44].map((n) => Math.abs(cleaned.length - n)));
  return cleaned.length * 2 - distance * 5;
}

function zonesFrom(blocks, scale) {
  const lines = [];
  (blocks || []).forEach((block) => {
    (block.paragraphs || []).forEach((paragraph) => {
      (paragraph.lines || []).forEach((line) => {
        const text = String(line.text || "").trim();
        const box = line.bbox;
        if (!text || !box) return;
        const toSrc = (n) => Math.max(0, Math.round(n / scale));
        lines.push({
          text,
          x0: toSrc(box.x0),
          y0: toSrc(box.y0),
          x1: toSrc(box.x1),
          y1: toSrc(box.y1),
          mrz: mrzLike(text),
        });
      });
    });
  });
  return lines;
}

async function recognize(buffer, params, output) {
  const result = await worker.recognize(buffer, params, output);
  return (result && result.data) || {};
}

async function prepare(buffer) {
  const base = sharp(buffer, { failOn: "none" }).rotate();
  const meta = await base.clone().metadata();
  const srcW = meta.width || 0;
  const srcH = meta.height || 0;
  if (!srcW || !srcH) throw new Error("image");
  const workW = Math.min(srcW, 1600);
  const work = await base.clone().resize({ width: workW, withoutEnlargement: true }).greyscale().normalise().sharpen().png().toBuffer();
  const info = await sharp(work).metadata();
  return { work, workW: info.width || workW, workH: info.height || srcH, scale: (info.width || workW) / srcW };
}

function bandOf(lines, workW, workH, scale) {
  const hits = lines.filter((line) => line.mrz && (line.x1 - line.x0) > (line.y1 - line.y0) * 3);
  if (hits.length) {
    const pad = 8;
    const left = Math.max(0, Math.min(...hits.map((line) => line.x0)) * scale - pad);
    const top = Math.max(0, Math.min(...hits.map((line) => line.y0)) * scale - pad);
    const right = Math.min(workW, Math.max(...hits.map((line) => line.x1)) * scale + pad);
    const bottom = Math.min(workH, Math.max(...hits.map((line) => line.y1)) * scale + pad);
    if (right - left >= 40 && bottom - top >= 16) {
      return { left: Math.floor(left), top: Math.floor(top), width: Math.floor(right - left), height: Math.floor(bottom - top) };
    }
  }
  const top = Math.floor(workH * 0.52);
  return { left: 0, top, width: workW, height: Math.max(20, workH - top) };
}

async function readBand(work, box, threshold) {
  const meta = await sharp(work).metadata();
  const maxW = meta.width || box.width;
  const maxH = meta.height || box.height;
  const left = Math.max(0, Math.min(box.left, maxW - 1));
  const top = Math.max(0, Math.min(box.top, maxH - 1));
  const region = {
    left,
    top,
    width: Math.max(1, Math.min(box.width, maxW - left)),
    height: Math.max(1, Math.min(box.height, maxH - top)),
  };
  let pipeline = sharp(work).extract(region).resize({ width: Math.min(1800, Math.max(region.width * 2, 1000)) }).greyscale().normalise();
  if (threshold) pipeline = pipeline.threshold(threshold);
  const image = await pipeline.png().toBuffer();
  const data = await recognize(image, {
    tessedit_char_whitelist: MRZ_WHITELIST,
    tessedit_pageseg_mode: PSM.SINGLE_BLOCK,
  }, { text: true });
  return String(data.text || "");
}

function nameLine(lines) {
  const rows = lines.map(cleanMrz).filter((line) => line.length >= 28);
  if (!rows.length) return "";
  if (rows[0].startsWith("P")) return rows[0];
  if (/^[IAC]/.test(rows[0]) && rows.length >= 3) return rows[2];
  return rows[0];
}

async function read(buffer) {
  try {
    const prepared = await prepare(buffer);
    const found = await recognize(prepared.work, {
      tessedit_pageseg_mode: PSM.AUTO,
    }, { text: true, blocks: true });
    const lines = zonesFrom(found.blocks, prepared.scale);
    let plain = "";
    let binary = "";
    try {
      const box = bandOf(lines, prepared.workW, prepared.workH, prepared.scale);
      plain = await readBand(prepared.work, box, 0);
      binary = await readBand(prepared.work, box, 150);
    } catch (error) {
      console.error("[mrz] bande", error && error.message ? error.message : error);
    }
    const best = lineQuality(binary) > lineQuality(plain) ? binary : plain;
    const nameA = nameLine(plain.split(/\n/));
    const nameB = nameLine(binary.split(/\n/));
    const nameConfirmed = nameA.length >= 28 && nameA === nameB;
    const mrzRows = lines.filter((line) => line.mrz);
    best.split(/\n/).map(cleanMrz).filter((line) => line.length >= 22).forEach((text, index) => {
      if (mrzRows[index]) mrzRows[index].text = text;
    });
    return { text: found.text || "", lines, mrzText: best, nameConfirmed };
  } catch {
    return { text: "", lines: [], mrzText: "", nameConfirmed: false };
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
