import {
  createHash,
  createHmac,
  pbkdf2,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { dataDir, readDb, type SigchDb } from "@/lib/store";

const pbkdf2Async = promisify(pbkdf2);

export const COOKIE = "sigch_session";
const TTL_MS = (Number(process.env.SIGCH_SESSION_HOURS) || 12) * 3600 * 1000;
const PBKDF2_IT = 150000; // identique au client (public/sigch-app.js)

export type SessionUser = {
  uid: string;
  login: string;
  role: string;
  hotelId: string | null;
  exp: number;
};

export type DbUser = {
  id: string;
  login: string;
  role: string;
  nom?: string;
  hotelId?: string | null;
  actif?: boolean;
  pass?: string;
  pw?: { salt: string; hash: string; it?: number };
  [k: string]: unknown;
};

/* ---------- secret de signature ---------- */
let secretPromise: Promise<Buffer> | null = null;
function getSecret(): Promise<Buffer> {
  if (secretPromise) return secretPromise;
  secretPromise = (async () => {
    const fromEnv = process.env.SIGCH_SECRET;
    if (fromEnv && fromEnv.length >= 16) return Buffer.from(fromEnv, "utf8");
    const file = path.join(dataDir, ".session-secret");
    try {
      const hex = (await readFile(file, "utf8")).trim();
      if (hex.length >= 32) return Buffer.from(hex, "hex");
    } catch {
      /* créé ci-dessous */
    }
    const fresh = randomBytes(32);
    await mkdir(dataDir, { recursive: true });
    await writeFile(file, fresh.toString("hex"), { mode: 0o600 });
    return fresh;
  })();
  return secretPromise;
}

const b64 = (b: Buffer | string) => Buffer.from(b).toString("base64url");

export async function signSession(u: { id: string; login: string; role: string; hotelId?: string | null }) {
  const payload: SessionUser = {
    uid: u.id,
    login: u.login,
    role: u.role,
    hotelId: u.hotelId ?? null,
    exp: Date.now() + TTL_MS,
  };
  const body = b64(JSON.stringify(payload));
  const sig = createHmac("sha256", await getSecret()).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function readCookie(request: Request, name: string): string | null {
  const raw = request.headers.get("cookie");
  if (!raw) return null;
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

/** Session valide (signature + expiration) — ne vérifie pas encore le compte en base. */
export async function getSession(request: Request): Promise<SessionUser | null> {
  const token = readCookie(request, COOKIE);
  if (!token) return null;
  const [body, sig] = token.split(".");
  if (!body || !sig) return null;
  const expected = createHmac("sha256", await getSecret()).update(body).digest();
  let given: Buffer;
  try {
    given = Buffer.from(sig, "base64url");
  } catch {
    return null;
  }
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  try {
    const s = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as SessionUser;
    if (!s || typeof s.uid !== "string" || typeof s.exp !== "number" || s.exp < Date.now()) return null;
    return s;
  } catch {
    return null;
  }
}

/** Session + compte toujours présent et actif dans la base. */
export async function requireUser(
  request: Request,
): Promise<{ session: SessionUser; user: DbUser; db: SigchDb } | null> {
  const session = await getSession(request);
  if (!session) return null;
  const db = await readDb();
  if (!db) return null;
  const user = (db.users as DbUser[]).find((u) => u && u.id === session.uid);
  if (!user || user.actif === false) return null;
  return { session: { ...session, role: user.role, hotelId: user.hotelId ?? null }, user, db };
}

export function isSecure(request: Request): boolean {
  return (
    request.headers.get("x-forwarded-proto") === "https" ||
    new URL(request.url).protocol === "https:"
  );
}

export function sessionCookie(token: string, request: Request, clear = false): string {
  const parts = [
    `${COOKIE}=${clear ? "" : token}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${clear ? 0 : Math.floor(TTL_MS / 1000)}`,
  ];
  if (isSecure(request)) parts.push("Secure");
  return parts.join("; ");
}

/* ---------- mots de passe ---------- */
const hex = (b: Buffer) => b.toString("hex");

export async function hashPassword(password: string) {
  const salt = randomBytes(16);
  const hash = await pbkdf2Async(password, salt, PBKDF2_IT, 32, "sha256");
  return { salt: hex(salt), hash: hex(hash), it: PBKDF2_IT };
}

function eq(a: string, b: string): boolean {
  const ha = createHash("sha256").update(a).digest();
  const hb = createHash("sha256").update(b).digest();
  return timingSafeEqual(ha, hb);
}

const DUMMY = { salt: "00".repeat(16), hash: "00".repeat(32), it: PBKDF2_IT };

export async function verifyPassword(user: DbUser | undefined, password: string): Promise<boolean> {
  if (typeof password !== "string" || password.length === 0 || password.length > 256) return false;
  if (!user) {
    // même coût de calcul qu'un vrai compte (évite de révéler les identifiants valides)
    await pbkdf2Async(password, Buffer.from(DUMMY.salt, "hex"), DUMMY.it, 32, "sha256");
    return false;
  }
  let ok = false;
  if (user.pw && typeof user.pw.hash === "string" && typeof user.pw.salt === "string") {
    const it = Number(user.pw.it) > 0 && Number(user.pw.it) <= 2_000_000 ? Number(user.pw.it) : PBKDF2_IT;
    const h = await pbkdf2Async(password, Buffer.from(user.pw.salt, "hex"), it, 32, "sha256");
    ok = eq(hex(h), user.pw.hash);
  }
  if (!ok && typeof user.pass === "string" && user.pass.length > 0) ok = eq(password, user.pass);
  return ok;
}

/* ---------- anti-force brute (mémoire du processus) ---------- */
type Bucket = { n: number; first: number; until: number };
const buckets = new Map<string, Bucket>();
const WINDOW = 10 * 60 * 1000;

export function clientIp(request: Request): string {
  const xf = request.headers.get("x-forwarded-for");
  if (xf) return xf.split(",")[0].trim().slice(0, 64);
  return request.headers.get("x-real-ip")?.slice(0, 64) || "local";
}

export function rateCheck(key: string): number {
  const b = buckets.get(key);
  if (!b) return 0;
  if (b.until > Date.now()) return Math.ceil((b.until - Date.now()) / 1000);
  if (Date.now() - b.first > WINDOW) buckets.delete(key);
  return 0;
}

export function rateFail(key: string, max: number, lockMs: number) {
  const now = Date.now();
  const b = buckets.get(key);
  if (!b || now - b.first > WINDOW) {
    buckets.set(key, { n: 1, first: now, until: 0 });
    return;
  }
  b.n += 1;
  if (b.n >= max) {
    b.until = now + lockMs;
    b.n = 0;
    b.first = now;
  }
  if (buckets.size > 5000) for (const [k, v] of buckets) if (v.until < now && now - v.first > WINDOW) buckets.delete(k);
}

export function rateReset(key: string) {
  buckets.delete(key);
}

/* ---------- défense CSRF : écritures JSON, même origine ---------- */
export function sameOrigin(request: Request): boolean {
  const origin = request.headers.get("origin");
  if (!origin) return true; // clients non navigateur
  try {
    const o = new URL(origin);
    const host = request.headers.get("x-forwarded-host") || request.headers.get("host");
    return !!host && o.host === host;
  } catch {
    return false;
  }
}

export function publicUser(u: DbUser) {
  return {
    id: u.id,
    login: u.login,
    role: u.role,
    nom: u.nom,
    hotelId: u.hotelId ?? null,
    dept: (u.dept as string | undefined) ?? null,
    mustChange: !!u.mustChange,
  };
}

export const noStore = { "Cache-Control": "no-store" };
