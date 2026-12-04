/**
 * Prueft data/networks.json und data/games.json:
 *  1. gegen die JSON-Schemas in data/schema/ (ajv, Draft 2020-12)
 *  2. auf inhaltliche Regeln, die ein Schema nicht ausdruecken kann
 *     (eindeutige IDs/AS-Nummern/Domains, gueltige CIDR-Bereiche, Verweise, Datumsangaben).
 *
 * Aufruf: npm run validate:data
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { ipToBigInt, inCidr } from '../site/src/analyzer/ip.ts';

type Json = Record<string, any>;

const ROOT = fileURLToPath(new URL('..', import.meta.url));

function readJson(path: string): Json {
  return JSON.parse(readFileSync(path, 'utf8')) as Json;
}

/** Gueltiger CIDR-Bereich mit Netzadresse (keine gesetzten Host-Bits)? */
export function checkCidr(cidr: string): string | null {
  const [base, lenStr] = cidr.split('/');
  const b = base ? ipToBigInt(base) : null;
  if (!b) return 'keine gueltige Adresse';
  const bits = b.version === 4 ? 32 : 128;
  const len = Number(lenStr);
  if (!Number.isInteger(len) || len < 0 || len > bits) return 'ungueltige Praefixlaenge';
  const hostBits = BigInt(bits - len);
  if ((b.value >> hostBits) << hostBits !== b.value) return 'Host-Bits gesetzt (keine Netzadresse)';
  return null;
}

function overlaps(a: string, b: string): boolean {
  const [ab] = a.split('/');
  const [bb] = b.split('/');
  return (!!ab && inCidr(ab, b)) || (!!bb && inCidr(bb, a));
}

export interface DataSet {
  networks: Json;
  games: Json;
  networksSchema: Json;
  gamesSchema: Json;
}

export function loadData(dir = join(ROOT, 'data')): DataSet {
  return {
    networks: readJson(join(dir, 'networks.json')),
    games: readJson(join(dir, 'games.json')),
    networksSchema: readJson(join(dir, 'schema', 'networks.schema.json')),
    gamesSchema: readJson(join(dir, 'schema', 'games.schema.json')),
  };
}

/** Liefert eine Liste von Fehlern (leer = alles in Ordnung). */
export function validateData(d: DataSet, today = new Date().toISOString().slice(0, 10)): string[] {
  const errors: string[] = [];
  const ajv = new Ajv2020({ allErrors: true, strict: true, allowMatchingProperties: true });
  ajv.addSchema(d.networksSchema, 'networks.schema.json');
  ajv.addSchema(d.gamesSchema, 'games.schema.json');
  for (const [file, schema, data] of [
    ['networks.json', 'networks.schema.json', d.networks],
    ['games.json', 'games.schema.json', d.games],
  ] as const) {
    const validate = ajv.getSchema(schema)!;
    if (!validate(data)) {
      for (const e of validate.errors ?? []) errors.push(`${file}${e.instancePath}: ${e.message}`);
    }
  }
  if (errors.length) return errors; // Inhaltliche Pruefung setzt gueltige Struktur voraus.

  const nets: Json[] = d.networks.networks;
  const games: Json[] = d.games.games;
  const netIds = new Set<string>();
  const asnOwner = new Map<number, string>();
  const rdnsOwner = new Map<string, string>();
  const allRanges: Array<{ id: string; r: string }> = [];
  const dates: Array<[string, string]> = [];

  for (const n of nets) {
    const where = `networks.json [${n.id}]`;
    if (netIds.has(n.id)) errors.push(`${where}: ID doppelt`);
    netIds.add(n.id);
    for (const a of n.asn ?? []) {
      if (asnOwner.has(a)) errors.push(`${where}: AS${a} schon bei "${asnOwner.get(a)}"`);
      asnOwner.set(a, n.id);
    }
    for (const r of n.rdns ?? []) {
      if (rdnsOwner.has(r)) errors.push(`${where}: Domain ${r} schon bei "${rdnsOwner.get(r)}"`);
      rdnsOwner.set(r, n.id);
    }
    for (const r of n.ranges ?? []) {
      const problem = checkCidr(r);
      if (problem) errors.push(`${where}: Bereich ${r}: ${problem}`);
      else allRanges.push({ id: n.id, r });
    }
    if (n.asnStatus === 'verified' && !(n.sources ?? []).length) errors.push(`${where}: "verified" ohne Quelle`);
    for (const s of n.sources ?? []) dates.push([where, s.date]);
    for (const i of n.issues ?? []) {
      for (const s of i.sources) dates.push([`${where} Problem ${i.id}`, s.date]);
      if (i.since) dates.push([`${where} Problem ${i.id}`, i.since]);
    }
  }
  for (let i = 0; i < allRanges.length; i++) {
    for (let j = i + 1; j < allRanges.length; j++) {
      const a = allRanges[i]!;
      const b = allRanges[j]!;
      if (a.id !== b.id && overlaps(a.r, b.r)) errors.push(`networks.json: Bereich ${a.r} (${a.id}) ueberschneidet ${b.r} (${b.id})`);
    }
  }
  // Verweise zwischen Netzen (Probleme "mit" anderen Netzen)
  for (const n of nets) {
    for (const i of n.issues ?? []) {
      for (const w of i.with ?? []) if (!netIds.has(w)) errors.push(`networks.json [${n.id}] Problem ${i.id}: unbekanntes Netz "${w}"`);
    }
  }

  const gameIds = new Set<string>();
  const procOwner = new Map<string, string>();
  for (const g of games) {
    const where = `games.json [${g.id}]`;
    if (gameIds.has(g.id)) errors.push(`${where}: ID doppelt`);
    gameIds.add(g.id);
    for (const p of g.processes ?? []) {
      const key = String(p).toLowerCase();
      if (procOwner.has(key)) errors.push(`${where}: Prozess ${p} schon bei "${procOwner.get(key)}"`);
      procOwner.set(key, g.id);
    }
    for (const id of g.networks ?? []) if (!netIds.has(id)) errors.push(`${where}: unbekanntes Netz "${id}"`);
    for (const s of g.servers ?? []) {
      for (const ip of s.ips ?? []) if (!ipToBigInt(ip)) errors.push(`${where}: ungueltige IP ${ip}`);
      for (const r of s.ranges ?? []) {
        const problem = checkCidr(r);
        if (problem) errors.push(`${where}: Bereich ${r}: ${problem}`);
      }
    }
    if ((g.connections ?? []).some((c: Json) => c.status === 'verified') && !(g.sources ?? []).length) {
      errors.push(`${where}: Verbindung "verified" ohne Quelle`);
    }
    for (const s of g.sources ?? []) dates.push([where, s.date]);
    for (const o of g.observations ?? []) dates.push([`${where} Beobachtung`, o.date]);
  }

  dates.push(['networks.json updated', d.networks.updated], ['games.json updated', d.games.updated]);
  for (const [where, date] of dates) {
    if (Number.isNaN(Date.parse(date))) errors.push(`${where}: ungueltiges Datum ${date}`);
    else if (date > today) errors.push(`${where}: Datum ${date} liegt in der Zukunft`);
  }
  return errors;
}

if (import.meta.main) {
  const errors = validateData(loadData());
  if (errors.length) {
    console.error(`Datenpruefung: ${errors.length} Fehler`);
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  const d = loadData();
  console.log(`Datenpruefung ok: ${d.networks.networks.length} Netze, ${d.games.games.length} Spiele.`);
}
