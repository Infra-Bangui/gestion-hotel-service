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

function scoreText(text) {
  const rows = String(text || "").toUpperCase().split(/\n/).map(cleanMrz).filter((row) => row.length >= 25);
  let score = 0;
  rows.forEach((row) => {
    const near = Math.min(...[30, 36, 44].map((n) => Math.abs(row.length - n)));
    score += Math.max(0, 36 - near * 6);
    if (/^P</.test(row) || /^[IAC]</.test(row)) score += 50;
  });
  return score;
}

function lowerBands(workW, workH) {
  return [0.48, 0.68].map((ratio) => {
    const top = Math.floor(workH * ratio);
    return { left: 0, top, width: workW, height: Math.max(28, workH - top) };
  });
}

async function readStrip(work, line, scale) {
  const pad = 6;
  const box = {
    left: Math.max(0, Math.floor(line.x0 * scale) - pad),
    top: Math.max(0, Math.floor(line.y0 * scale) - pad),
    width: Math.floor((line.x1 - line.x0) * scale) + pad * 2,
    height: Math.floor((line.y1 - line.y0) * scale) + pad * 2,
  };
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
  const image = await sharp(work).extract(region).resize({ height: 96 }).greyscale().normalise().sharpen().png().toBuffer();
  const data = await recognize(image, {
    tessedit_char_whitelist: MRZ_WHITELIST,
    tessedit_pageseg_mode: PSM.SINGLE_LINE,
  }, { text: true });
  return cleanMrz(data.text || "");
}

async function read(buffer) {
  try {
    const prepared = await prepare(buffer);
    const found = await recognize(prepared.work, {
      tessedit_pageseg_mode: PSM.AUTO,
    }, { text: true, blocks: true });
    const lines = zonesFrom(found.blocks, prepared.scale);
    const candidates = [];
    const remember = (text) => {
      const score = scoreText(text);
      if (text && text.trim()) candidates.push({ text, score });
    };
    const regions = [bandOf(lines, prepared.workW, prepared.workH, prepared.scale), ...lowerBands(prepared.workW, prepared.workH)];
    for (const region of regions) {
      try { remember(await readBand(prepared.work, region, 0)); }
      catch (error) { console.error("[mrz] bande", error && error.message ? error.message : error); }
    }
    const strips = lines
      .filter((line) => (line.x1 - line.x0) > (line.y1 - line.y0) * 4 && line.y0 > 0)
      .sort((a, b) => a.y0 - b.y0)
      .slice(-3);
    const stripText = [];
    for (const line of strips) {
      try {
        const text = await readStrip(prepared.work, line, prepared.scale);
        if (text.length >= 20) {
          stripText.push(text);
          line.text = text;
          line.mrz = true;
        }
      } catch (error) {
        console.error("[mrz] ligne", error && error.message ? error.message : error);
      }
    }
    if (stripText.length) remember(stripText.join("\n"));
    candidates.sort((a, b) => b.score - a.score);
    const best = candidates[0] ? candidates[0].text : "";
    console.log(`[mrz] ${lines.length} zone(s), score ${candidates[0] ? candidates[0].score : 0}`);
    return { text: found.text || "", lines, mrzText: best, nameConfirmed: candidates[0] ? candidates[0].score >= 70 : false };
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
