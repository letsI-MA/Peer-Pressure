/**
 * Zuordnung Hop -> Netz (AS) anhand von data/asn.json.
 *
 * Reihenfolge: 1. AS-Nummer aus dem Log (mtr -z, eigenes Tool)
 *              2. Domain des Reverse-DNS-Namens (z. B. *.dtag.de -> AS3320)
 */
import type { Hop } from './model.ts';

export type NetworkType = 'isp' | 'carrier' | 'hoster' | 'cdn' | 'game' | 'ixp' | 'other';

export interface NetworkEntry {
  asn: number;
  name: string;
  type: NetworkType;
  country?: string;
  rdns?: string[];
  source?: string;
}

/** Aufgeloestes Netz eines Hops. `key` ist eindeutig ("AS3320"). */
export interface NetInfo {
  key: string;
  asn: number;
  name: string | null;
  type: NetworkType | null;
}

export interface NetworkDb {
  byAsn(asn: number): NetworkEntry | undefined;
  resolve(hop: Pick<Hop, 'asn' | 'host'>): NetInfo | null;
}

export function createNetworkDb(entries: readonly NetworkEntry[] = []): NetworkDb {
  const asnMap = new Map(entries.map((e) => [e.asn, e]));
  // Laengste Domain zuerst, damit spezifische Eintraege gewinnen.
  const domains = entries
    .flatMap((e) => (e.rdns ?? []).map((d) => ({ d: d.toLowerCase(), e })))
    .sort((a, b) => b.d.length - a.d.length);

  const info = (asn: number, e: NetworkEntry | undefined): NetInfo => ({
    key: `AS${asn}`,
    asn,
    name: e?.name ?? null,
    type: e?.type ?? null,
  });

  return {
    byAsn: (asn) => asnMap.get(asn),
    resolve(hop) {
      if (hop.asn !== null) return info(hop.asn, asnMap.get(hop.asn));
      if (hop.host) {
        const h = hop.host.toLowerCase().replace(/\.$/, '');
        const hit = domains.find(({ d }) => h === d || h.endsWith(`.${d}`));
        if (hit) return info(hit.e.asn, hit.e);
      }
      return null;
    },
  };
}

/** Bequemer Konstruktor direkt aus dem Inhalt von data/asn.json. */
export function networkDbFromJson(json: { networks?: NetworkEntry[] }): NetworkDb {
  return createNetworkDb(json.networks ?? []);
}
