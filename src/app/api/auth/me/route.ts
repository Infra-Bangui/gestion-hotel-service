import { noStore, publicUser, requireUser } from "@/lib/auth";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET(request: Request) {
  const ctx = await requireUser(request);
  if (!ctx) return Response.json({ ok: false, error: "auth" }, { status: 401, headers: noStore });
  return Response.json({ ok: true, user: publicUser(ctx.user) }, { headers: noStore });
}
