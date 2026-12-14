import { hashPassword, type DbUser } from "@/lib/auth";
import type { SigchDb } from "@/lib/store";

const HEX = /^[0-9a-f]+$/i;

function validPw(pw: unknown): pw is NonNullable<DbUser["pw"]> {
  if (!pw || typeof pw !== "object") return false;
  const p = pw as Record<string, unknown>;
  return (
    typeof p.salt === "string" && p.salt.length >= 16 && p.salt.length <= 128 && HEX.test(p.salt) &&
    typeof p.hash === "string" && p.hash.length === 64 && HEX.test(p.hash)
  );
}

/** Retire les secrets avant de renvoyer la base à un client. */
export function publicDb(db: SigchDb): SigchDb {
  const users = (db.users as DbUser[]).map((u) => {
    if (!u || typeof u !== "object") return u;
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { pass, pw, ...rest } = u;
    return rest;
  });
  const connectors = (db.connectors as Record<string, unknown>[]).map((c) => {
    if (!c || typeof c !== "object") return c;
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { token, apiKey, secret, ...rest } = c;
    return rest;
  });
  return { ...db, users, connectors };
}

/** Identifiants d'un compte : nouveau mot de passe fourni > haché fourni > ancien. */
async function credsFor(incoming: DbUser, prev: DbUser | undefined) {
  if (typeof incoming.pass === "string" && incoming.pass.length > 0 && incoming.pass.length <= 256) {
    return hashPassword(incoming.pass);
  }
  if (validPw(incoming.pw)) return incoming.pw;
  if (prev) {
    if (validPw(prev.pw)) return prev.pw;
    if (typeof prev.pass === "string" && prev.pass) return hashPassword(prev.pass); // migration du clair
  }
  return undefined;
}

async function seal(incoming: DbUser, prev: DbUser | undefined): Promise<DbUser> {
  const pw = await credsFor(incoming, prev);
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  const { pass, pw: _pw, ...rest } = incoming;
  return pw ? { ...rest, pw } : (rest as DbUser);
}

const asUsers = (v: unknown[]): DbUser[] =>
  v.filter((u): u is DbUser => !!u && typeof u === "object" && typeof (u as DbUser).id === "string");

/**
 * Fusionne la base envoyée par un client avec celle du serveur selon le rôle de l'auteur.
 * `actor === null` : amorçage d'une base vide (tout est accepté).
 */
export async function guardedMerge(
  existing: SigchDb | null,
  incoming: SigchDb,
  actor: { id: string; role: string } | null,
): Promise<SigchDb> {
  const role = actor?.role ?? "ADMIN";
  const out: SigchDb = { ...incoming };
  const prevUsers = existing ? asUsers(existing.users) : [];
  const inUsers = asUsers(incoming.users);

  if (role === "ADMIN" || role === "POLICE") {
    const users: DbUser[] = [];
    for (const u of inUsers) {
      const prev = prevUsers.find((p) => p.id === u.id);
      if (role === "POLICE") {
        // la police ne crée ni ne modifie de compte administrateur
        if (prev?.role === "ADMIN") { users.push(prev); continue; }
        if (u.role === "ADMIN") continue;
      }
      users.push(await seal(u, prev));
    }
    for (const p of prevUsers) {
      if (role === "POLICE" && p.role === "ADMIN" && !users.some((u) => u.id === p.id)) users.push(p);
    }
    // ne jamais se retrouver sans administrateur
    if (!users.some((u) => u.role === "ADMIN" && u.actif !== false)) {
      for (const p of prevUsers) if (p.role === "ADMIN" && !users.some((u) => u.id === p.id)) users.push(p);
    }
    out.users = users;
  } else {
    // autres rôles : comptes inchangés, sauf le leur (mot de passe, dernière connexion, compteurs)
    const users: DbUser[] = [];
    for (const p of prevUsers) {
      if (actor && p.id === actor.id) {
        const mine = inUsers.find((u) => u.id === p.id);
        if (mine) {
          const pw = await credsFor(mine, p);
          users.push({
            ...p,
            lastLogin: mine.lastLogin ?? p.lastLogin,
            secFails: mine.secFails ?? p.secFails,
            lockUntil: mine.lockUntil ?? null,
            mustChange: mine.mustChange === false ? false : p.mustChange,
            ...(pw ? { pw } : {}),
            pass: undefined,
          });
          continue;
        }
      }
      users.push(await seal(p, p));
    }
    out.users = users;
  }

  if (existing) {
    // collections réservées
    if (role !== "ADMIN") {
      out.hotels = existing.hotels;
      out.connectors = existing.connectors;
    }
    if (role !== "ADMIN" && role !== "POLICE") out.watchlist = existing.watchlist;
    if (role !== "ADMIN" && role !== "FISCAL") out.fiscal = existing.fiscal;
  }
  return out;
}
