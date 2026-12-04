/**
 * Parser fuer mtr im Report-Modus: `mtr -r`, `-rw`, `-rwb`, `-rwbz` usw.
 *
 * Start: 2026-11-28T20:15:03+0100
 * HOST: laptop                    Loss%   Snt   Last   Avg  Best  Wrst StDev
 *   1.|-- _gateway                 0.0%   200    1.1   1.3   0.9   4.0   0.4
 *   2. AS3320   p3e9bf337.dip0.t-ipconnect.de (62.155.243.55)  0.0%  ...   (mit -z und -b)
 *   3.|-- ???                     100.0   200    0.0   0.0   0.0   0.0   0.0
 *
 * Die Spalten werden aus der HOST-Zeile gelesen, damit auch `--order` funktioniert.
 * Zusatzzeilen fuer alternative Pfade (mehrere IPs pro Hop, nur mit -b) werden ignoriert.
 */
import { newHop, newTrace, ParseError, type Hop, type Trace } from '../model.ts';
import { lossFrom, num, parseHostField, round1, splitLines } from '../util.ts';

const DEFAULT_COLS = ['Loss%', 'Snt', 'Last', 'Avg', 'Best', 'Wrst', 'StDev'];
/** Hop-Zeile: "  3.|-- ..." oder "  3. AS..." – nach dem Punkt muss '|' oder Leerraum folgen (sonst waere es eine IP). */
const HOP_LINE = /^\s*(\d+)\.(?=[|\s])\s*(?:\|--\s*)?(.*)$/;
const AS_TOKEN = /^AS(\d+|\?\?\?)$/i;

export function looksLikeMtrReport(text: string): boolean {
  return /^\s*HOST:\s*\S+.*Loss%/im.test(text) || /^\s*\d+\.\|--\s/m.test(text);
}

export function parseMtrReport(text: string): Trace {
  const trace = newTrace('mtr-report');
  let cols = DEFAULT_COLS;

  for (const line of splitLines(text)) {
    const start = /^\s*Start:\s*(.+?)\s*$/.exec(line);
    if (start?.[1]) {
      trace.startedAt = start[1];
      continue;
    }
    const header = /^\s*HOST:\s*(\S+)\s+(.*?)\s*$/.exec(line);
    if (header?.[1] && header[2]) {
      trace.sourceHost = header[1];
      cols = header[2].split(/\s+/);
      continue;
    }
    const m = HOP_LINE.exec(line);
    if (!m?.[1]) continue;
    const hop = parseHopLine(Number(m[1]), m[2] ?? '', cols);
    if (hop) trace.hops.push(hop);
  }

  if (trace.hops.length === 0) throw new ParseError('no_hops', 'mtr: keine Hop-Zeilen gefunden');
  const last = trace.hops[trace.hops.length - 1];
  if (last && !last.noReply) {
    trace.target = last.host ?? last.ip;
    trace.targetIp = last.ip;
  }
  return trace;
}

function parseHopLine(n: number, rest: string, cols: string[]): Hop | null {
  const tokens = rest.trim().split(/\s+/);
  if (tokens.length < cols.length + 1) return null;
  const values = tokens.slice(tokens.length - cols.length);
  const hostTokens = tokens.slice(0, tokens.length - cols.length);

  const hop = newHop(n);
  const asMatch = hostTokens[0] ? AS_TOKEN.exec(hostTokens[0]) : null;
  if (asMatch) {
    hostTokens.shift();
    hop.asn = asMatch[1] && asMatch[1] !== '???' ? Number(asMatch[1]) : null;
  }
  const field = parseHostField(hostTokens.join(' '));
  hop.host = field.host;
  hop.ip = field.ip;
  hop.noReply = field.noReply;

  let lossCol = 0;
  cols.forEach((col, i) => {
    const v = num(values[i]);
    switch (col.toLowerCase()) {
      case 'loss%': lossCol = v ?? 0; break;
      case 'snt': hop.sent = v; break;
      case 'rcv': hop.recv = v; break;
      case 'last': hop.last = v; break;
      case 'avg': hop.avg = v; break;
      case 'best': hop.best = v; break;
      case 'wrst': hop.worst = v; break;
      case 'stdev': hop.stdev = v; break;
      default: break; // Gmean, Jttr, Javg, ... werden nicht benoetigt
    }
  });
  if (hop.recv === null && hop.sent !== null) {
    hop.recv = Math.round(hop.sent * (1 - lossCol / 100));
  }
  hop.lossPct = hop.recv !== null && cols.some((c) => c.toLowerCase() === 'rcv')
    ? lossFrom(hop.sent, hop.recv, lossCol)
    : round1(lossCol);

  if (hop.noReply || hop.recv === 0) {
    hop.last = hop.avg = hop.best = hop.worst = hop.stdev = null;
  }
  return hop;
}
