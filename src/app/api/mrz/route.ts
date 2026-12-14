import { requireUser } from "@/lib/auth";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const MAX_IMAGE = 3_500_000;

function serverBase() {
  return (process.env.MRZ_URL || "http://sigch-mrz:8290").replace(/\/$/, "");
}

export async function GET() {
  try {
    const response = await fetch(`${serverBase()}/health`, { signal: AbortSignal.timeout(3000) });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.ok) return Response.json({ ok: false }, { status: 503 });
    return Response.json({ ok: true });
  } catch {
    return Response.json({ ok: false }, { status: 503 });
  }
}

export async function POST(request: Request) {
  if (!(await requireUser(request))) return Response.json({ error: "auth" }, { status: 401 });
  let image = "";
  try {
    const body = await request.json();
    image = typeof body?.image === "string" ? body.image : "";
  } catch {
    return Response.json({ error: "image" }, { status: 400 });
  }
  if (!image.startsWith("data:image/") || image.length > MAX_IMAGE) {
    return Response.json({ error: "image" }, { status: 400 });
  }

  try {
    const response = await fetch(`${serverBase()}/read`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ image }),
      signal: AbortSignal.timeout(25000),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) return Response.json({ error: "mrz" }, { status: 503 });
    const lines = Array.isArray(data.lines) ? data.lines.slice(0, 40) : [];
    return Response.json({
      text: typeof data.text === "string" ? data.text : "",
      lines,
      mrzText: typeof data.mrzText === "string" ? data.mrzText : "",
      nameConfirmed: data.nameConfirmed === true,
    });
  } catch {
    return Response.json({ error: "mrz" }, { status: 503 });
  }
}
