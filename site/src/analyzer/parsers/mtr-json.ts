/**
 * Parser fuer `mtr --json` (mtr >= 0.87).
 *
 * { "report": { "mtr": { "src": "...", "dst": "...", "tests": 10, ... },
 *               "hubs": [ { "count": 1, "host": "...", "ASN": "AS3320",
 *                           "Loss%": 0.0, "Snt": 10, "Last": 0.5, "Avg": 0.6,
 *                           "Best": 0.4, "Wrst": 1.0, "StDev": 0.2 } ] } }
 *
 * Aeltere Versionen liefern "count" als String – wird beides akzeptiert.
 */
import { newHop, newTrace, ParseError, type Trace } from '../model.ts';
import { num, parseHostField, round1 } from '../util.ts';

type Json = Record<string, unknown>;

function isObj(v: unknown): v is Json {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function looksLikeMtrJson(obj: unknown): boolean {
  return isObj(obj) && isObj(obj.report) && Array.isArray(obj.report.hubs);
}

export function parseMtrJson(obj: unknown): Trace {
  if (!looksLikeMtrJson(obj)) throw new ParseError('invalid', 'mtr --json: "report.hubs" fehlt');
  const report = (obj as { report: Json }).report;
  const hubs = report.hubs as unknown[];
  const info = isObj(report.mtr) ? report.mtr : {};
  const trace = newTrace('mtr-json');

  trace.target = typeof info.dst === 'string' ? info.dst : null;
  trace.sourceHost = typeof info.src === 'string' ? info.src : null;
  if (info.tests !== undefined) trace.meta.cycles = num(info.tests as string | number);

  hubs.forEach((raw, i) => {
    if (!isObj(raw)) return;
    const hop = newHop(num(raw.count as string | number) ?? i + 1);
    const field = parseHostField(String(raw.host ?? ''));
    hop.host = field.host;
    hop.ip = field.ip;
    hop.noReply = field.noReply;
    if (typeof raw.ASN === 'string') {
      const m = /^AS(\d+)$/i.exec(raw.ASN);
      hop.asn = m?.[1] ? Number(m[1]) : null;
    }
    hop.sent = num(raw.Snt as number);
    hop.recv = raw.Rcv !== undefined ? num(raw.Rcv as number) : null;
    hop.lossPct = round1(num(raw['Loss%'] as number) ?? 0);
    if (hop.recv === null && hop.sent !== null) hop.recv = Math.round(hop.sent * (1 - hop.lossPct / 100));
    if (!hop.noReply && hop.recv !== 0) {
      hop.last = num(raw.Last as number);
      hop.avg = num(raw.Avg as number);
      hop.best = num(raw.Best as number);
      hop.worst = num(raw.Wrst as number);
      hop.stdev = num(raw.StDev as number);
    }
    trace.hops.push(hop);
  });

  if (trace.hops.length === 0) throw new ParseError('no_hops', 'mtr --json: keine Hops');
  trace.hops.sort((a, b) => a.n - b.n);
  const last = trace.hops[trace.hops.length - 1];
  if (last && !last.noReply) trace.targetIp = last.ip;
  return trace;
}
