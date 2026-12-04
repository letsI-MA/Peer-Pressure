/**
 * Parser fuer WinMTR "Export TEXT".
 *
 * |------------------------------------------------------------------------------------------|
 * |                       Host              -   %  | Sent | Recv | Best | Avrg | Wrst | Last |
 * |------------------------------------------------|------|------|------|------|------|------|
 * |                               fritz.box -    0 |  300 |  300 |    0 |    1 |    6 |    1 |
 * |                   No response from host -  100 |   60 |    0 |    0 |    0 |    0 |    0 |
 */
import { newHop, newTrace, ParseError, type Trace } from '../model.ts';
import { lossFrom, parseHostField, splitLines } from '../util.ts';

const ROW =
  /^\s*\|\s*(.*?)\s+-\s+(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*$/;

export function looksLikeWinMtr(text: string): boolean {
  return /WinMTR/i.test(text) || /\|\s*Sent\s*\|\s*Recv\s*\|/i.test(text);
}

export function parseWinMtr(text: string): Trace {
  const trace = newTrace('winmtr');
  for (const line of splitLines(text)) {
    const m = ROW.exec(line);
    if (!m) continue;
    const field = parseHostField(m[1] ?? '');
    const hop = newHop(trace.hops.length + 1);
    hop.host = field.host;
    hop.ip = field.ip;
    hop.noReply = field.noReply;
    hop.sent = Number(m[3]);
    hop.recv = Number(m[4]);
    hop.lossPct = lossFrom(hop.sent, hop.recv, Number(m[2]));
    if (!hop.noReply && hop.recv > 0) {
      hop.best = Number(m[5]);
      hop.avg = Number(m[6]);
      hop.worst = Number(m[7]);
      hop.last = Number(m[8]);
    }
    trace.hops.push(hop);
  }
  if (trace.hops.length === 0) throw new ParseError('no_hops', 'WinMTR: keine Hop-Zeilen gefunden');

  const version = /WinMTR\s+v?([\d.]+)/i.exec(text);
  if (version?.[1]) trace.meta.toolVersion = version[1];

  const last = trace.hops[trace.hops.length - 1];
  if (last && !last.noReply) {
    trace.target = last.host ?? last.ip;
    trace.targetIp = last.ip;
  }
  return trace;
}
