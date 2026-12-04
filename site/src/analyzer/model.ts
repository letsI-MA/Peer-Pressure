/**
 * Gemeinsames Datenmodell fuer alle Eingabeformate.
 *
 * Jeder Parser (WinMTR, mtr, pathping, eigenes Tool) liefert einen `Trace`.
 * Die Auswertung (`analyze.ts`) kennt nur dieses Modell, nicht die Formate.
 */

export type TraceFormat = 'winmtr' | 'mtr-report' | 'mtr-json' | 'pathping' | 'peerpressure';

/** Wurde ein Hop beim Anonymisieren veraendert, steht hier warum. */
export type RedactKind = 'private' | 'isp' | 'self';

export interface Hop {
  /** Hop-Nummer (TTL), beginnend bei 1. */
  n: number;
  /** Hostname (Reverse-DNS), falls bekannt und verschieden von der IP. */
  host: string | null;
  /** IP-Adresse, falls bekannt. */
  ip: string | null;
  /** Autonomes System (z. B. 3320), falls im Log enthalten oder nachgeschlagen. */
  asn: number | null;
  /** Name des AS, falls bekannt (eigenes Tool oder Online-Lookup). */
  asName?: string | null;
  /** Herkunft von `asn`: aus dem Log oder per Opt-in-Lookup ergaenzt. */
  asnSource?: 'log' | 'lookup';
  /** Gesendete Pakete. */
  sent: number | null;
  /** Empfangene Antworten. */
  recv: number | null;
  /** Verlust in Prozent (0–100). */
  lossPct: number;
  /** Latenzen in Millisekunden. */
  last: number | null;
  best: number | null;
  avg: number | null;
  worst: number | null;
  /** Standardabweichung der Latenz (nur mtr und eigenes Tool). */
  stdev: number | null;
  /** Hop hat nie geantwortet und keine Adresse ("???", "No response from host"). */
  noReply: boolean;
  /** Gesetzt, wenn der Hop anonymisiert wurde. */
  redacted?: RedactKind;
}

/** TCP-Connect-Messung zum Zielport (nur eigenes Tool). */
export interface TcpProbe {
  port: number;
  sent: number;
  ok: number;
  lossPct: number;
  best: number | null;
  avg: number | null;
  worst: number | null;
  stdev: number | null;
}

export type MetaValue = string | number | boolean | null;

export interface Trace {
  format: TraceFormat;
  /** Ziel wie angegeben (Hostname oder IP). */
  target: string | null;
  /** Aufgeloeste Ziel-IP, falls bekannt. */
  targetIp: string | null;
  /** Name des messenden Rechners – datenschutzrelevant, wird beim Anonymisieren entfernt. */
  sourceHost: string | null;
  /** Startzeit der Messung, wie im Log angegeben. */
  startedAt: string | null;
  /** Weitere formatspezifische Angaben (z. B. Tool-Version, Dauer). */
  meta: Record<string, MetaValue>;
  hops: Hop[];
  tcp: TcpProbe | null;
}

/** Fehler beim Einlesen. `code` wird in der UI uebersetzt. */
export class ParseError extends Error {
  code: 'empty' | 'unknown_format' | 'invalid' | 'no_hops';
  constructor(code: ParseError['code'], message?: string) {
    super(message ?? code);
    this.name = 'ParseError';
    this.code = code;
  }
}

export function newTrace(format: TraceFormat): Trace {
  return {
    format,
    target: null,
    targetIp: null,
    sourceHost: null,
    startedAt: null,
    meta: {},
    hops: [],
    tcp: null,
  };
}

export function newHop(n: number): Hop {
  return {
    n,
    host: null,
    ip: null,
    asn: null,
    sent: null,
    recv: null,
    lossPct: 0,
    last: null,
    best: null,
    avg: null,
    worst: null,
    stdev: null,
    noReply: false,
  };
}
