import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";

export type SigchDb = {
  users: unknown[];
  hotels: unknown[];
  sejours: unknown[];
  watchlist: unknown[];
  journal: unknown[];
  alerts: unknown[];
  fiscal: { tva: number; sejour: number; impot: number } | null;
  lastSync: string | null;
  dirty: number;
};

const dataDir = process.env.SIGCH_DATA_DIR || path.join(process.cwd(), ".data");
const dbFile = path.join(dataDir, "sigch.json");

let queue: Promise<unknown> = Promise.resolve();

function lock<T>(fn: () => Promise<T>): Promise<T> {
  const run = queue.then(fn, fn);
  queue = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

export function isSigchDb(value: unknown): value is SigchDb {
  if (!value || typeof value !== "object") return false;
  const d = value as Record<string, unknown>;
  return Array.isArray(d.hotels) && Array.isArray(d.users);
}

function normalizeFiscal(v: unknown): SigchDb["fiscal"] {
  if (!v || typeof v !== "object") return null;
  const f = v as Record<string, unknown>;
  const n = (x: unknown) => (Number.isFinite(Number(x)) && Number(x) >= 0 ? Number(x) : 0);
  return { tva: n(f.tva), sejour: n(f.sejour), impot: n(f.impot) };
}

export function normalizeDb(value: SigchDb): SigchDb {
  return {
    users: Array.isArray(value.users) ? value.users : [],
    hotels: Array.isArray(value.hotels) ? value.hotels : [],
    sejours: Array.isArray(value.sejours) ? value.sejours : [],
    watchlist: Array.isArray(value.watchlist) ? value.watchlist : [],
    journal: Array.isArray(value.journal) ? value.journal : [],
    alerts: Array.isArray(value.alerts) ? value.alerts : [],
    fiscal: normalizeFiscal(value.fiscal),
    lastSync: typeof value.lastSync === "string" ? value.lastSync : null,
    dirty: Number(value.dirty) || Date.now(),
  };
}

export async function readDb(): Promise<SigchDb | null> {
  return lock(async () => {
    try {
      const raw = await readFile(dbFile, "utf8");
      const parsed: unknown = JSON.parse(raw);
      if (!isSigchDb(parsed)) return null;
      return normalizeDb(parsed);
    } catch {
      return null;
    }
  });
}

export async function writeDb(value: SigchDb): Promise<SigchDb> {
  const data = normalizeDb({ ...value, dirty: Number(value.dirty) || Date.now() });
  return lock(async () => {
    await mkdir(dataDir, { recursive: true });
    const tmp = `${dbFile}.${process.pid}.tmp`;
    await writeFile(tmp, JSON.stringify(data), "utf8");
    await rename(tmp, dbFile);
    return data;
  });
}
