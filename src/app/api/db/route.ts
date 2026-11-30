import { isSigchDb, normalizeDb, readDb, writeDb } from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const MAX_BYTES = 8 * 1024 * 1024;

export async function GET() {
  const data = await readDb();
  return Response.json({ ok: true, data });
}

export async function PUT(request: Request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > MAX_BYTES) {
    return Response.json({ ok: false, error: "payload trop volumineux" }, { status: 413 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json({ ok: false, error: "JSON invalide" }, { status: 400 });
  }

  const payload =
    body && typeof body === "object" && "data" in body
      ? (body as { data: unknown }).data
      : body;

  if (!isSigchDb(payload)) {
    return Response.json({ ok: false, error: "base invalide" }, { status: 400 });
  }

  const saved = await writeDb(normalizeDb(payload));
  return Response.json({ ok: true, data: saved });
}
