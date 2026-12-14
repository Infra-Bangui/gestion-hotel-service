import { noStore, requireUser, sameOrigin } from "@/lib/auth";
import { guardedMerge, publicDb } from "@/lib/db-guard";
import { isSigchDb, normalizeDb, readDb, writeDb } from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const MAX_BYTES = 8 * 1024 * 1024;
const unauth = () => Response.json({ ok: false, error: "auth" }, { status: 401, headers: noStore });

/**
 * GET /api/db            → base complète (sans mots de passe ni jetons), session requise.
 * GET /api/db?meta=1     → { dirty } seulement (interrogation légère).
 * Supporte If-None-Match (ETag = version `dirty`) → 304.
 */
export async function GET(request: Request) {
  const ctx = await requireUser(request);
  if (!ctx) {
    // base vide : le premier poste peut l'amorcer (le client reçoit data:null)
    if (!(await readDb())) return Response.json({ ok: true, data: null }, { headers: noStore });
    return unauth();
  }

  const dirty = String(ctx.db.dirty ?? 0);
  const etag = `"${dirty}"`;
  const url = new URL(request.url);
  if (url.searchParams.get("meta") === "1") {
    return Response.json({ ok: true, dirty: Number(dirty) }, { headers: { ...noStore, ETag: etag } });
  }
  if (request.headers.get("if-none-match") === etag) {
    return new Response(null, { status: 304, headers: { ...noStore, ETag: etag } });
  }
  return Response.json({ ok: true, data: publicDb(ctx.db) }, { headers: { ...noStore, ETag: etag } });
}

export async function PUT(request: Request) {
  if (!sameOrigin(request)) {
    return Response.json({ ok: false, error: "origine" }, { status: 403, headers: noStore });
  }
  if (!(request.headers.get("content-type") || "").includes("application/json")) {
    return Response.json({ ok: false, error: "content-type" }, { status: 415, headers: noStore });
  }

  const existing = await readDb();
  const ctx = existing ? await requireUser(request) : null;
  if (existing && !ctx) return unauth(); // seule une base vide s'amorce sans session

  let text: string;
  try {
    text = await request.text();
  } catch {
    return Response.json({ ok: false, error: "lecture" }, { status: 400, headers: noStore });
  }
  if (text.length > MAX_BYTES) {
    return Response.json({ ok: false, error: "payload trop volumineux" }, { status: 413, headers: noStore });
  }

  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return Response.json({ ok: false, error: "JSON invalide" }, { status: 400, headers: noStore });
  }
  const payload =
    body && typeof body === "object" && "data" in body ? (body as { data: unknown }).data : body;
  if (!isSigchDb(payload)) {
    return Response.json({ ok: false, error: "base invalide" }, { status: 400, headers: noStore });
  }

  // Lecture seule (audit) : modifications ignorées, la base serveur est renvoyée telle quelle.
  if (ctx && ctx.user.role === "AUDIT") {
    return Response.json({ ok: true, readOnly: true, data: publicDb(ctx.db) }, { headers: noStore });
  }

  const merged = await guardedMerge(
    existing,
    normalizeDb(payload),
    ctx ? { id: ctx.user.id, role: ctx.user.role } : null,
  );
  const saved = await writeDb(normalizeDb(merged));
  return Response.json({ ok: true, data: publicDb(saved) }, { headers: noStore });
}
