import { clientIp, noStore, rateCheck, rateFail, rateReset, requireUser, sameOrigin, verifyPassword } from "@/lib/auth";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

/** Vérifie le mot de passe actuel de l'utilisateur connecté (changement de mot de passe). */
export async function POST(request: Request) {
  if (!sameOrigin(request)) return Response.json({ ok: false, error: "origine" }, { status: 403, headers: noStore });
  const ctx = await requireUser(request);
  if (!ctx) return Response.json({ ok: false, error: "auth" }, { status: 401, headers: noStore });

  const key = `v:${clientIp(request)}:${ctx.user.id}`;
  const wait = rateCheck(key);
  if (wait > 0) return Response.json({ ok: false, error: "locked", retryAfter: wait }, { status: 429, headers: noStore });

  let password = "";
  try {
    const body = await request.json();
    password = typeof body?.password === "string" ? body.password : "";
  } catch {
    return Response.json({ ok: false, error: "JSON invalide" }, { status: 400, headers: noStore });
  }
  const ok = await verifyPassword(ctx.user, password);
  if (!ok) {
    rateFail(key, 5, 5 * 60 * 1000);
    return Response.json({ ok: false, error: "bad_password" }, { status: 401, headers: noStore });
  }
  rateReset(key);
  return Response.json({ ok: true }, { headers: noStore });
}
