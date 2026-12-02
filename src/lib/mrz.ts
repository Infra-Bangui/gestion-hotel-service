/** Lecture des bandes MRZ (ICAO 9303) : passeport TD3, CNI TD1 et TD2. */

export type MrzFields = {
  typeDoc: "PASSEPORT" | "CNI";
  nom: string;
  prenom: string;
  numDoc: string;
  nationalite: string;
  dateNaissance: string;
  sexe: "" | "M" | "F";
  lines: string[];
};

const WEIGHTS = [7, 3, 1];

export function mrzCheckDigit(input: string): string {
  let sum = 0;
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    let v = 0;
    if (c >= "0" && c <= "9") v = c.charCodeAt(0) - 48;
    else if (c >= "A" && c <= "Z") v = c.charCodeAt(0) - 55;
    sum += v * WEIGHTS[i % 3];
  }
  return String(sum % 10);
}

function clean(s: string): string {
  return s.toUpperCase().replace(/[«‹]/g, "<").replace(/[^A-Z0-9<]/g, "");
}

function digitOk(field: string, digit: string): boolean {
  return digit >= "0" && digit <= "9" && mrzCheckDigit(field) === digit;
}

function birth(s: string): string {
  if (!/^\d{6}$/.test(s)) return "";
  const month = Number(s.slice(2, 4));
  const day = Number(s.slice(4, 6));
  if (month < 1 || month > 12 || day < 1 || day > 31) return "";
  const year = Number(s.slice(0, 2));
  return `${year > 30 ? "19" : "20"}${s.slice(0, 2)}-${s.slice(2, 4)}-${s.slice(4, 6)}`;
}

function sexOf(c: string): "" | "M" | "F" {
  return c === "M" || c === "F" ? c : "";
}

function person(field: string): { nom: string; prenom: string } | null {
  const parts = field.split("<<");
  const nom = parts[0].replace(/</g, " ").replace(/\s+/g, " ").trim();
  const prenom = parts.slice(1).join(" ").replace(/</g, " ").replace(/\s+/g, " ").trim();
  if (!/^[A-Z][A-Z .'-]{0,59}$/.test(nom)) return null;
  if (prenom && !/^[A-Z][A-Z .'-]{0,79}$/.test(prenom)) return null;
  return { nom, prenom };
}

function nationality(code: string): string {
  if (code === "D<<") return "DEU";
  const letters = code.replace(/</g, "");
  return /^[A-Z]{3}$/.test(letters) ? letters : "";
}

type Hit = { fields: MrzFields; checked: boolean };

function td3(a: string, b: string): Hit | null {
  if (a.length < 44 || b.length < 44 || !a.startsWith("P")) return null;
  const l1 = a.slice(0, 44);
  const l2 = b.slice(0, 44);
  const who = person(l1.slice(5));
  if (!who) return null;
  const numDoc = l2.slice(0, 9).replace(/</g, "");
  const nat = nationality(l2.slice(10, 13));
  if (numDoc.length < 4 || !/^[A-Z0-9]+$/.test(numDoc) || !nat) return null;
  return {
    checked: digitOk(l2.slice(0, 9), l2[9]) && digitOk(l2.slice(13, 19), l2[19]),
    fields: {
      typeDoc: "PASSEPORT",
      ...who,
      numDoc,
      nationalite: nat,
      dateNaissance: birth(l2.slice(13, 19)),
      sexe: sexOf(l2[20]),
      lines: [l1, l2],
    },
  };
}

function td1(a: string, b: string, c: string): Hit | null {
  if (a.length < 30 || b.length < 30 || c.length < 30 || !/^[IAC]/.test(a)) return null;
  const l1 = a.slice(0, 30);
  const l2 = b.slice(0, 30);
  const l3 = c.slice(0, 30);
  const who = person(l3);
  if (!who) return null;
  const numDoc = l1.slice(5, 14).replace(/</g, "");
  const nat = nationality(l2.slice(15, 18));
  if (numDoc.length < 4 || !/^[A-Z0-9]+$/.test(numDoc) || !nat) return null;
  return {
    checked: digitOk(l1.slice(5, 14), l1[14]) && digitOk(l2.slice(0, 6), l2[6]),
    fields: {
      typeDoc: "CNI",
      ...who,
      numDoc,
      nationalite: nat,
      dateNaissance: birth(l2.slice(0, 6)),
      sexe: sexOf(l2[7]),
      lines: [l1, l2, l3],
    },
  };
}

function td2(a: string, b: string): Hit | null {
  if (a.length < 36 || b.length < 36 || !/^[IAC]/.test(a)) return null;
  const l1 = a.slice(0, 36);
  const l2 = b.slice(0, 36);
  const who = person(l1.slice(5));
  if (!who) return null;
  const numDoc = l2.slice(0, 9).replace(/</g, "");
  const nat = nationality(l2.slice(10, 13));
  if (numDoc.length < 4 || !/^[A-Z0-9]+$/.test(numDoc) || !nat) return null;
  return {
    checked: digitOk(l2.slice(0, 9), l2[9]) && digitOk(l2.slice(13, 19), l2[19]),
    fields: {
      typeDoc: "CNI",
      ...who,
      numDoc,
      nationalite: nat,
      dateNaissance: birth(l2.slice(13, 19)),
      sexe: sexOf(l2[20]),
      lines: [l1, l2],
    },
  };
}

function better(current: Hit | null, next: Hit | null): Hit | null {
  if (!next) return current;
  if (!current) return next;
  if (next.checked && !current.checked) return next;
  return current;
}

function consider(groups: string[][]): Hit | null {
  let best: Hit | null = null;
  for (const group of groups) {
    if (!group.length) continue;
    if (group[0].startsWith("P") && group.length >= 2) best = better(best, td3(group[0], group[1]));
    if (/^[IAC]/.test(group[0])) {
      if (group.length >= 3) best = better(best, td1(group[0], group[1], group[2]));
      if (group.length >= 2) best = better(best, td2(group[0], group[1]));
    }
  }
  return best;
}

/* Une vraie bande commence par P<, I<, A<, C<, ID ou AC, suivi d'une lettre de pays.
   I<< au milieu d'un nom (…I<<JEAN) n'est pas un début de document. */
function blobGroups(blob: string): string[][] {
  const out: string[][] = [];
  const starts = new Set<number>();
  if (blob.length >= 72) starts.add(0);
  const mark = /P<[A-Z]|[IAC]<[A-Z]|ID[A-Z]|AC[A-Z]/g;
  for (let found = mark.exec(blob); found; found = mark.exec(blob)) starts.add(found.index);
  for (const i of starts) {
    const rest = blob.slice(i);
    if (rest.startsWith("P") && rest.length >= 88) out.push([rest.slice(0, 44), rest.slice(44, 88)]);
    if (/^[IAC]/.test(rest) && rest.length >= 90) out.push([rest.slice(0, 30), rest.slice(30, 60), rest.slice(60, 90)]);
    if (/^[IAC]/.test(rest) && rest.length >= 72) out.push([rest.slice(0, 36), rest.slice(36, 72)]);
  }
  return out;
}

function fit(lines: string[]): string[] {
  if (!lines.length) return lines;
  if (lines[0].startsWith("P")) return lines.slice(0, 2).map((line) => line.padEnd(44, "<").slice(0, 44));
  if (lines.length >= 3 && lines[0].length <= 32) return lines.slice(0, 3).map((line) => line.padEnd(30, "<").slice(0, 30));
  return lines.slice(0, 2).map((line) => line.padEnd(36, "<").slice(0, 36));
}

export function parseMRZ(raw: string, opts?: { requireCheck?: boolean }): MrzFields | null {
  if (!raw || !String(raw).trim()) return null;
  const upper = String(raw).toUpperCase().replace(/[«‹]/g, "<");
  const lines = upper.split(/[\r\n]+/).map(clean).filter((line) => line.length >= 28);
  const fromLines = lines.length >= 2 ? consider([fit(lines)]) : null;
  if (fromLines && (!opts?.requireCheck || fromLines.checked)) return fromLines.fields;
  const fromBlob = consider(blobGroups(clean(upper)));
  const best = better(fromLines, fromBlob);
  if (!best) return null;
  if (opts?.requireCheck && !best.checked) return null;
  return best.fields;
}
