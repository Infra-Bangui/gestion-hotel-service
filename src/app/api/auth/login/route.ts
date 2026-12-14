import {
  clientIp,
  publicUser,
  rateCheck,
  rateFail,
  rateReset,
  sameOrigin,
  sessionCookie,
  signSession,
  verifyPassword,
  noStore,
  type DbUser,
} from "@/lib/auth";
import { readDb } from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function POST(request: Request) {
  if (!sameOrigin(request)) return Response.json({ ok: false, error: "origine" }, { status: 403, headers: noStore });

  let login = "";
  let password = "";
  try {
    const body = await request.json();
    login = typeof body?.login === "string" ? body.login.trim().slice(0, 80) : "";
    password = typeof body?.password === "string" ? body.password : "";
  } catch {
    return Response.json({ ok: false, error: "JSON invalide" }, { status: 400, headers: noStore });
  }
  if (!login || !password) return Response.json({ ok: false, error: "bad_login" }, { status: 400, headers: noStore });

  const ip = clientIp(request);
  const kUser = `u:${ip}:${login.toLowerCase()}`;
  const kIp = `ip:${ip}`;
  const wait = Math.max(rateCheck(kUser), rateCheck(kIp));
  if (wait > 0) {
    return Response.json({ ok: false, error: "locked", retryAfter: wait }, { status: 429, headers: { ...noStore, "Retry-After": String(wait) } });
  }

  const db = await readDb();
  if (!db) return Response.json({ ok: false, error: "no_db" }, { status: 409, headers: noStore });

  const lower = login.toLowerCase();
  const user = (db.users as DbUser[]).find(
    (u) => u && (u.login === login || String(u.login || "").toLowerCase() === lower),
  );
  const active = !!user && user.actif !== false;
  const ok = await verifyPassword(active ? user : undefined, password);
  if (!ok || !user) {
    rateFail(kUser, 5, 5 * 60 * 1000);
    rateFail(kIp, 40, 5 * 60 * 1000);
    return Response.json({ ok: false, error: "bad_login" }, { status: 401, headers: noStore });
  }

  rateReset(kUser);
  const token = await signSession(user);
  return Response.json(
    { ok: true, user: publicUser(user) },
    { headers: { ...noStore, "Set-Cookie": sessionCookie(token, request) } },
  );
}
