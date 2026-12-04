/**
 * Zuordnung Hop -> Netz anhand von data/networks.json.
 *
 * Reihenfolge:
 *  1. AS-Nummer am Hop (aus dem Log, oder per Opt-in-Lookup ergaenzt – siehe lookup.ts)
 *  2. lokales Mapping: Reverse-DNS-Domain (z. B. *.dtag.de) oder IP-Range
 */
import { inCidr } from './ip.ts';
import type { Hop } from './model.ts';

export type NetworkType = 'isp' | 'carrier' | 'cloud' | 'cdn' | 'game' | 'hoster' | 'ixp' | 'other';

/** Text je Sprache, z. B. { "de": "..." }. */
export type LocalizedText = Record<string, string>;

export interface SourceRef {
  url: string;
  title?: string;
  /** Datum der Quelle bzw. des Abrufs (YYYY-MM-DD). */
  date: string;
}

/** Bekanntes Problem eines Netzes, optional nur in Verbindung mit bestimmten anderen Netzen. */
export interface NetworkIssue {
  id: string;
  summary: LocalizedText;
  /** IDs anderer Netze, mit denen das Problem auftritt (z. B. Provider X <-> Carrier Y). */
  with?: string[];
  since?: string;
  until?: string | null;
  sources: SourceRef[];
}

export interface NetworkEntry {
  /** Stabile ID, z. B. "telekom". */
  id: string;
  name: string;
  type: NetworkType;
  country?: string;
  asn?: number[];
  /** "unverified" = AS-Nummer noch zu verifizieren. */
  asnStatus?: 'verified' | 'unverified';
  /** Domains im Reverse-DNS der Router. */
  rdns?: string[];
  /** IP-Bereiche in CIDR-Schreibweise. */
  ranges?: string[];
  notes?: LocalizedText;
  issues?: NetworkIssue[];
  sources?: SourceRef[];
}

/** Aufgeloestes Netz eines Hops. */
export interface NetInfo {
  /** Eindeutiger Schluessel: Netz-ID aus den Daten, sonst "AS<nr>". */
  key: string;
  /** Netz-ID aus networks.json, falls dort bekannt. */
  id: string | null;
  asn: number | null;
  name: string | null;
  type: NetworkType | null;
  /** Woher die Zuordnung stammt. */
  via: 'asn' | 'lookup' | 'rdns' | 'range';
}

export interface NetworkDb {
  entry(id: string): NetworkEntry | undefined;
  byAsn(asn: number): NetworkEntry | undefined;
  resolve(hop: Pick<Hop, 'asn' | 'host' | 'ip'> & Partial<Pick<Hop, 'asName' | 'asnSource'>>): NetInfo | null;
}

export function createNetworkDb(entries: readonly NetworkEntry[] = []): NetworkDb {
  const byId = new Map(entries.map((e) => [e.id, e]));
  const asnMap = new Map<number, NetworkEntry>();
  for (const e of entries) for (const a of e.asn ?? []) asnMap.set(a, e);
  // Laengste Domain zuerst, damit spezifische Eintraege gewinnen.
  const domains = entries
    .flatMap((e) => (e.rdns ?? []).map((d) => ({ d: d.toLowerCase(), e })))
    .sort((a, b) => b.d.length - a.d.length);
  const ranges = entries.flatMap((e) => (e.ranges ?? []).map((r) => ({ r, e })));

  const fromEntry = (e: NetworkEntry, via: NetInfo['via'], asn?: number | null): NetInfo => ({
    key: e.id,
    id: e.id,
    asn: asn ?? e.asn?.[0] ?? null,
    name: e.name,
    type: e.type,
    via,
  });

  return {
    entry: (id) => byId.get(id),
    byAsn: (asn) => asnMap.get(asn),
    resolve(hop) {
      const viaAsn: NetInfo['via'] = hop.asnSource === 'lookup' ? 'lookup' : 'asn';
      if (hop.asn !== null) {
        const e = asnMap.get(hop.asn);
        if (e) return fromEntry(e, viaAsn, hop.asn);
        return { key: `AS${hop.asn}`, id: null, asn: hop.asn, name: hop.asName ?? null, type: null, via: viaAsn };
      }
      if (hop.host) {
        const h = hop.host.toLowerCase().replace(/\.$/, '');
        const hit = domains.find(({ d }) => h === d || h.endsWith(`.${d}`));
        if (hit) return fromEntry(hit.e, 'rdns');
      }
      if (hop.ip) {
        const hit = ranges.find(({ r }) => inCidr(hop.ip!, r));
        if (hit) return fromEntry(hit.e, 'range');
      }
      return null;
    },
  };
}

/** Bequemer Konstruktor direkt aus dem Inhalt von data/networks.json. */
export function networkDbFromJson(json: { networks?: NetworkEntry[] }): NetworkDb {
  return createNetworkDb(json.networks ?? []);
}
