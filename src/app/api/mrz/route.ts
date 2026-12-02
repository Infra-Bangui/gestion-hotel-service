export const dynamic = "force-dynamic";

const MAX_IMAGE = 3_500_000;

export async function POST(request: Request) {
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

  const base = process.env.MRZ_URL || "http://sigch-mrz:8290";
  try {
    const response = await fetch(`${base.replace(/\/$/, "")}/read`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ image }),
      signal: AbortSignal.timeout(12000),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) return Response.json({ error: "mrz" }, { status: 502 });
    return Response.json({ text: typeof data.text === "string" ? data.text : "" });
  } catch {
    return Response.json({ error: "mrz" }, { status: 503 });
  }
}
