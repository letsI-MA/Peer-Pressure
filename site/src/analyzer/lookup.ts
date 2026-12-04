/**
 * OPTIONALER Online-Lookup IP -> Netz (AS) ueber die RIPEstat Data API.
 *
 * Datenschutz:
 *  - Wird nur aufgerufen, wenn der Nutzer ausdruecklich zustimmt (Opt-in in der UI).
 *  - An RIPEstat (RIPE NCC, Amsterdam) gehen ausschliesslich die oeffentlichen IPs
 *    von Routern/Servern aus dem Log – NIE private Adressen, CGNAT, die eigene
 *    oeffentliche IP oder anonymisierte (maskierte) Hops.
 *  - Ergebnisse werden nur im Speicher gecacht (kein localStorage, keine Cookies).
 *
 * Nachgeschlagen werden nur Hops, die weder das Log (AS-Spalte) noch das lokale
 * Mapping aus data/networks.json auflösen kann.
 */
import { classifyIp } from './ip.ts';
import type { Trace } from './model.ts';
import type { NetworkDb } from './networks.ts';

export interface IpNetworkInfo {
  asn: number | null;
  holder: string | null;
  prefix: string | null;
}

export type IpLookup = (ip: string) => Promise<IpNetworkInfo | null>;

export const RIPESTAT_BASE = 'https://stat.ripe.net/data/prefix-overview/data.json';

export interface RipeStatOptions {
  /** Fuer Tests ersetzbar. Standard: globales fetch. */
  fetch?: typeof fetch;
  baseUrl?: string;
  /** Von RIPEstat erbetene Kennung der Anwendung (kein Personenbezug). */
  sourceApp?: string;
  timeoutMs?: number;
}

/** Erzeugt eine Lookup-Funktion mit In-Memory-Cache (pro Seitenaufruf). */
export function createRipeStatLookup(opts: RipeStatOptions = {}): IpLookup {
  const doFetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
  const base = opts.baseUrl ?? RIPESTAT_BASE;
  const sourceApp = opts.sourceApp ?? 'peerpressure';
  const timeoutMs = opts.timeoutMs ?? 8000;
  const cache = new Map<string, Promise<IpNetworkInfo | null>>();

  return (ip) => {
    if (classifyIp(ip) !== 'public') return Promise.resolve(null);
    const cached = cache.get(ip);
    if (cached) return cached;
    const url = `${base}?resource=${encodeURIComponent(ip)}&sourceapp=${encodeURIComponent(sourceApp)}`;
    const p = (async (): Promise<IpNetworkInfo | null> => {
      try {
        const res = await doFetch(url, {
          signal: AbortSignal.timeout(timeoutMs),
          credentials: 'omit',
          referrerPolicy: 'no-referrer',
        });
        if (!res.ok) return null;
        return parseRipeStatPrefixOverview(await res.json());
      } catch {
        return null;
      }
    })();
    cache.set(ip, p);
    return p;
  };
}

/** Antwort von /data/prefix-overview/ auswerten. */
export function parseRipeStatPrefixOverview(json: unknown): IpNetworkInfo | null {
  const data = (json as { data?: { asns?: unknown; resource?: unknown } } | null)?.data;
  if (!data || !Array.isArray(data.asns)) return null;
  const first = data.asns[0] as { asn?: unknown; holder?: unknown } | undefined;
  const asn = typeof first?.asn === 'number' ? first.asn : Number(first?.asn);
  return {
    asn: Number.isInteger(asn) && asn > 0 ? asn : null,
    holder: typeof first?.holder === 'string' ? first.holder : null,
    prefix: typeof data.resource === 'string' ? data.resource : null,
  };
}

export interface LookupScope {
  /** IPs, die nie nachgeschlagen werden duerfen (z. B. eigene oeffentliche IP). */
  exclude?: string[];
}

/**
 * Welche IPs wuerden nachgeschlagen? Die UI zeigt diese Liste VOR der Zustimmung an.
 */
export function lookupCandidates(trace: Trace, db: NetworkDb | undefined, scope: LookupScope = {}): string[] {
  const exclude = new Set((scope.exclude ?? []).map((s) => s.trim()).filter(Boolean));
  const out = new Set<string>();
  for (const h of trace.hops) {
    if (!h.ip || h.redacted || h.noReply) continue;
    if (classifyIp(h.ip) !== 'public' || exclude.has(h.ip)) continue;
    if (h.asn !== null) continue;
    if (db?.resolve(h)) continue;
    out.add(h.ip);
  }
  return [...out];
}

export interface EnrichResult {
  trace: Trace;
  /** Tatsaechlich abgefragte IPs. */
  queried: string[];
  /** IPs ohne verwertbares Ergebnis. */
  failed: string[];
}

/**
 * Ergaenzt fehlende AS-Infos per Lookup. Gibt einen neuen Trace zurueck (Original bleibt unveraendert).
 * Abfragen laufen mit begrenzter Parallelitaet, um den Dienst nicht zu belasten.
 */
export async function enrichTrace(
  trace: Trace,
  db: NetworkDb | undefined,
  lookup: IpLookup,
  scope: LookupScope & { concurrency?: number } = {},
): Promise<EnrichResult> {
  const ips = lookupCandidates(trace, db, scope);
  const results = new Map<string, IpNetworkInfo | null>();
  const queue = [...ips];
  const workers = Array.from({ length: Math.max(1, scope.concurrency ?? 3) }, async () => {
    for (let ip = queue.shift(); ip !== undefined; ip = queue.shift()) {
      results.set(ip, await lookup(ip));
    }
  });
  await Promise.all(workers);

  const hops = trace.hops.map((h) => {
    const r = h.ip ? results.get(h.ip) : undefined;
    if (!r || r.asn === null) return { ...h };
    return { ...h, asn: r.asn, asName: r.holder, asnSource: 'lookup' as const };
  });
  return {
    trace: { ...trace, hops, meta: { ...trace.meta, asLookup: 'ripestat' } },
    queried: ips,
    failed: ips.filter((ip) => !results.get(ip)?.asn),
  };
}
