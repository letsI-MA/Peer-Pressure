/**
 * Parser fuer die JSON-Ausgabe des eigenen Mess-Tools (Format: docs/tool-json-format.md).
 */
import { newHop, newTrace, ParseError, type MetaValue, type TcpProbe, type Trace } from '../model.ts';
import { num, round1 } from '../util.ts';

export const PEERPRESSURE_FORMAT = 'peerpressure-trace';
export const PEERPRESSURE_VERSION = 1;
/** Sammeldatei: mehrere nacheinander gemessene Ziele (z. B. Spielserver + Vergleichsziel). */
export const PEERPRESSURE_BATCH_FORMAT = 'peerpressure-batch';

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);

export function looksLikePeerPressureBatch(obj: unknown): boolean {
  return isObj(obj) && obj.format === PEERPRESSURE_BATCH_FORMAT;
}

/** Liest eine Sammeldatei. Jeder Eintrag in `traces` ist ein vollstaendiges peerpressure-trace. */
export function parsePeerPressureBatch(obj: unknown): Trace[] {
  if (!looksLikePeerPressureBatch(obj)) throw new ParseError('invalid', 'Keine PeerPressure-Sammeldatei');
  const o = obj as Json;
  if (o.version !== PEERPRESSURE_VERSION) {
    throw new ParseError('invalid', `Nicht unterstuetzte Formatversion: ${String(o.version)}`);
  }
  if (!Array.isArray(o.traces) || o.traces.length === 0) throw new ParseError('no_hops', '"traces" fehlt oder ist leer');
  return o.traces.map((t) => parsePeerPressure(t));
}

export function looksLikePeerPressure(obj: unknown): boolean {
  return isObj(obj) && obj.format === PEERPRESSURE_FORMAT;
}

export function parsePeerPressure(obj: unknown): Trace {
  if (!looksLikePeerPressure(obj)) throw new ParseError('invalid', 'Kein PeerPressure-JSON');
  const o = obj as Json;
  if (o.version !== PEERPRESSURE_VERSION) {
    throw new ParseError('invalid', `Nicht unterstuetzte Formatversion: ${String(o.version)}`);
  }
  if (!Array.isArray(o.hops)) throw new ParseError('invalid', '"hops" fehlt');

  const trace = newTrace('peerpressure');
  const target = isObj(o.target) ? o.target : {};
  trace.target = str(target.host) ?? str(target.ip);
  trace.targetIp = str(target.ip);
  trace.startedAt = str(o.startedAt);

  const meta: Record<string, MetaValue> = {
    toolVersion: isObj(o.tool) ? str(o.tool.version) : null,
    durationSec: num(o.durationSec as number),
    intervalMs: num(o.intervalMs as number),
    anonymized: o.anonymized === true,
    targetPort: num(target.port as number),
    protocol: str(target.protocol),
    gameId: str(target.gameId),
    process: str(target.process),
    /** "game" = gewaehltes Ziel, "reference" = Vergleichsziel (z. B. 1.1.1.1) */
    targetRole: str(target.role),
  };
  for (const [k, v] of Object.entries(meta)) if (v !== null) trace.meta[k] = v;

  for (const raw of o.hops) {
    if (!isObj(raw)) continue;
    const hop = newHop(num(raw.hop as number) ?? trace.hops.length + 1);
    hop.ip = str(raw.ip);
    hop.host = str(raw.host);
    hop.asn = num(raw.asn as number);
    if (hop.asn !== null) {
      hop.asnSource = 'log';
      hop.asName = str(raw.asName);
    }
    hop.sent = num(raw.sent as number);
    hop.recv = num(raw.recv as number);
    hop.lossPct = round1(num(raw.lossPct as number) ?? 0);
    // Vom Tool anonymisierte Hops: Adresse entfernt/maskiert, aber der Router hat geantwortet.
    if (raw.redacted === 'private' || raw.redacted === 'isp' || raw.redacted === 'self') hop.redacted = raw.redacted;
    hop.noReply = hop.ip === null && hop.host === null && !hop.redacted;
    if (hop.recv !== 0 && !hop.noReply) {
      hop.last = num(raw.last as number);
      hop.best = num(raw.best as number);
      hop.avg = num(raw.avg as number);
      hop.worst = num(raw.worst as number);
      hop.stdev = num(raw.stdev as number);
    }
    trace.hops.push(hop);
  }
  if (trace.hops.length === 0) throw new ParseError('no_hops', 'PeerPressure-JSON ohne Hops');
  trace.hops.sort((a, b) => a.n - b.n);

  if (isObj(o.tcp)) {
    const t = o.tcp;
    const tcp: TcpProbe = {
      port: num(t.port as number) ?? 0,
      sent: num(t.sent as number) ?? 0,
      ok: num(t.ok as number) ?? 0,
      lossPct: round1(num(t.lossPct as number) ?? 0),
      best: num(t.best as number),
      avg: num(t.avg as number),
      worst: num(t.worst as number),
      stdev: num(t.stdev as number),
    };
    trace.tcp = tcp;
  }
  return trace;
}
