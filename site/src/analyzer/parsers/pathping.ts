/**
 * Parser fuer Windows `pathping` (deutsche und englische Ausgabe).
 *
 * Ausgewertet wird nur der Statistik-Teil:
 *   Hops  RTT    Lost/Sent = Pct  Lost/Sent = Pct  Address
 *     0                                           DESKTOP-ABC [192.168.178.27]
 *                                   0/ 100 =  0%   |
 *     1    2ms     0/ 100 =  0%     0/ 100 =  0%  fritz.box [192.168.178.1]
 *
 * Die erste Prozentangabe ("Source to Here" / "Quelle zum Abs.") entspricht dem
 * Verlust bei mtr und wird als `lossPct` verwendet. pathping liefert nur einen
 * mittleren RTT pro Hop – Best/Worst/StDev bleiben leer.
 */
import { newHop, newTrace, ParseError, type Trace } from '../model.ts';
import { parseHostField, splitLines } from '../util.ts';

const STAT =
  /^\s*(\d+)\s+(\d+\s*ms|---|\*)?\s+(\d+)\s*\/\s*(\d+)\s*=\s*(\d+)%\s+(\d+)\s*\/\s*(\d+)\s*=\s*(\d+)%\s+(.+?)\s*$/i;
const SOURCE = /^\s*0\s{2,}(\S.*?)\s*$/;
const TARGET = /^\s*(?:tracing route to|routenverfolgung zu|ablaufverfolgung (?:der route )?zu)\s+(.+?)\s*$/i;

export function looksLikePathping(text: string): boolean {
  return /\d+\s*\/\s*\d+\s*=\s*\d+%\s+\d+\s*\/\s*\d+\s*=\s*\d+%/.test(text);
}

export function parsePathping(text: string): Trace {
  const trace = newTrace('pathping');
  for (const line of splitLines(text)) {
    const t = TARGET.exec(line);
    if (t?.[1] && trace.target === null) {
      // "example.com [1.2.3.4] über maximal 30 Abschnitte:" -> Zusatz abschneiden
      const cleaned = t[1].replace(/\s+(over a maximum|über maximal|ueber maximal).*$/i, '');
      const f = parseHostField(cleaned);
      trace.target = f.host ?? f.ip;
      trace.targetIp = f.ip;
      continue;
    }
    const m = STAT.exec(line);
    if (m) {
      const hop = newHop(Number(m[1]));
      const lost = Number(m[3]);
      const sent = Number(m[4]);
      const field = parseHostField(m[9] ?? '');
      hop.host = field.host;
      hop.ip = field.ip;
      hop.noReply = field.noReply;
      hop.sent = sent;
      hop.recv = Math.max(0, sent - lost);
      hop.lossPct = sent > 0 ? Math.round((lost / sent) * 1000) / 10 : Number(m[5]);
      const rtt = m[2] && /\d/.test(m[2]) ? Number.parseInt(m[2], 10) : null;
      if (hop.recv > 0) hop.avg = rtt;
      trace.hops.push(hop);
      continue;
    }
    const s = SOURCE.exec(line);
    if (s?.[1] && trace.sourceHost === null) {
      const f = parseHostField(s[1]);
      trace.sourceHost = f.host ?? f.ip;
      if (f.ip) trace.meta.sourceIp = f.ip;
    }
  }

  // Statistik-Zeilen koennen bei Kopierfehlern doppelt vorkommen -> je Hop nur die letzte behalten.
  const byHop = new Map(trace.hops.map((h) => [h.n, h]));
  trace.hops = [...byHop.values()].sort((a, b) => a.n - b.n);
  if (trace.hops.length === 0) throw new ParseError('no_hops', 'pathping: keine Statistik-Zeilen gefunden');
  if (trace.targetIp === null) {
    const last = trace.hops[trace.hops.length - 1];
    if (last && !last.noReply) trace.targetIp = last.ip;
  }
  return trace;
}
