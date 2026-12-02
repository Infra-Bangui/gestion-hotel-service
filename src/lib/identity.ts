/** Champs lisibles sur une CNI ou un passeport, en dehors de la bande MRZ. */

export type CardFields = {
  nom: string;
  prenom: string;
  sexe: "" | "M" | "F";
  dateNaissance: string;
  nationalite: string;
  typeDoc: "" | "CNI" | "PASSEPORT";
  numDoc: string;
  lieu: string;
  filiation: string;
};

const EMPTY: CardFields = {
  nom: "",
  prenom: "",
  sexe: "",
  dateNaissance: "",
  nationalite: "",
  typeDoc: "",
  numDoc: "",
  lieu: "",
  filiation: "",
};

function tidy(value: string): string {
  return value.replace(/\s+/g, " ").replace(/^[:\-–.\s]+/, "").trim();
}

function nameOf(value: string): string {
  const cleaned = tidy(value).replace(/\s+(date|sexe|n[°o]|fils|fille|profession|domicile|signature).*$/i, "");
  if (!/^[\p{L}][\p{L}'’ .-]{1,60}$/u.test(cleaned)) return "";
  return cleaned.replace(/\b\p{L}/gu, (letter) => letter.toUpperCase());
}

function after(text: string, label: RegExp): string {
  const found = text.match(label);
  return found ? found[1] : "";
}

export function readCard(raw: string): CardFields | null {
  const text = String(raw || "").replace(/\r/g, "");
  if (text.trim().length < 8) return null;
  const fields = { ...EMPTY };

  fields.prenom = nameOf(after(text, /pr[eé]noms?\s*[:\-]?\s*([^\n]+)/i));
  fields.nom = nameOf(after(text, /(?:^|\n)\s*nom(?:\s+de\s+famille)?\s*[:\-]?\s*([^\n]+)/i));
  if (!fields.nom) {
    const before = text.split(/pr[eé]noms?\b/i)[0] || "";
    const candidate = before.split("\n").map((line) => line.trim()).filter((line) => /^[\p{L}][\p{L}'’ .-]{2,40}$/u.test(line) && !/publique|identit|carte|passeport|national/i.test(line)).pop();
    if (candidate) fields.nom = nameOf(candidate);
  }

  const birth = text.match(/(\d{2})\s*[./-]\s*(\d{2})\s*[./-]\s*(\d{4})(?:\s+([^\n]+))?/);
  if (birth) {
    const day = Number(birth[1]);
    const month = Number(birth[2]);
    const year = Number(birth[3]);
    if (month >= 1 && month <= 12 && day >= 1 && day <= 31 && year > 1900 && year < 2100) {
      fields.dateNaissance = `${birth[3]}-${birth[2]}-${birth[1]}`;
    }
    const place = tidy(birth[4] || "").replace(/\s+(sexe|fils|fille|et\s+de|n[°o]).*$/i, "");
    if (place && !/^\d/.test(place)) fields.lieu = nameOf(place) || place;
  }

  const sex = text.match(/\bsexe\s*[:\-]?\s*(masculin|f[eé]minin|[MF])\b/i);
  if (sex) fields.sexe = /^f/i.test(sex[1]) ? "F" : "M";

  const numero = text.match(/(?:n[°º]|num[eé]ro)(?:\s+(?:de\s+la\s+carte|du\s+document))?\s*[:\-]?\s*([A-Z0-9][A-Z0-9 /-]{3,24})/i);
  if (numero) {
    const token = numero[1].replace(/[^A-Z0-9]/gi, "");
    const digits = (token.match(/\d/g) || []).length;
    if (digits >= 4 && digits * 2 >= token.length) fields.numDoc = token.slice(0, 20);
  }

  const filiation = text.match(/(?:fils|fille)\s+de\s+([^\n]+)/i) || text.match(/(?:^|\n)\s*et\s+de\s+([^\n]+)/i);
  if (filiation) fields.filiation = tidy(filiation[1]);

  if (/carte\s+nationale|nationale\s+d['’]?identit|\bcni\b/i.test(text)) fields.typeDoc = "CNI";
  else if (/passeport/i.test(text)) fields.typeDoc = "PASSEPORT";
  if (/centrafric/i.test(text)) fields.nationalite = "CAF";
  else {
    const nat = after(text, /nationalit[eé]\s*[:\-]?\s*([A-Za-zÀ-ÿ]{3,})/i);
    if (/^caf$/i.test(nat) || /centrafric/i.test(nat)) fields.nationalite = "CAF";
    else if (/^[A-Z]{3}$/i.test(nat)) fields.nationalite = nat.toUpperCase();
  }

  const useful = fields.nom || fields.prenom || fields.dateNaissance || fields.numDoc;
  return useful ? fields : null;
}
