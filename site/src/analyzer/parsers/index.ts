/**
 * Formaterkennung und gemeinsamer Einstieg: parseTrace(text) -> Trace,
 * parseTraces(text) -> Trace[] (fuer Sammeldateien des Tools mit mehreren Zielen).
 */
import { ParseError, type Trace, type TraceFormat } from '../model.ts';
import { looksLikeMtrJson, parseMtrJson } from './mtr-json.ts';
import { looksLikeMtrReport, parseMtrReport } from './mtr-report.ts';
import { looksLikePathping, parsePathping } from './pathping.ts';
import {
  looksLikePeerPressure,
  looksLikePeerPressureBatch,
  parsePeerPressure,
  parsePeerPressureBatch,
} from './peerpressure.ts';
import { looksLikeWinMtr, parseWinMtr } from './winmtr.ts';

export { parseMtrJson, parseMtrReport, parsePathping, parsePeerPressure, parsePeerPressureBatch, parseWinMtr };

function tryJson(text: string): unknown {
  const t = text.trim();
  if (!t.startsWith('{')) return undefined;
  try {
    return JSON.parse(t);
  } catch {
    return undefined;
  }
}

export function detectFormat(text: string): TraceFormat | null {
  const clean = text.replace(/^﻿/, '');
  const json = tryJson(clean);
  if (json !== undefined) {
    if (looksLikePeerPressure(json) || looksLikePeerPressureBatch(json)) return 'peerpressure';
    if (looksLikeMtrJson(json)) return 'mtr-json';
    return null;
  }
  if (looksLikeWinMtr(clean)) return 'winmtr';
  if (looksLikePathping(clean)) return 'pathping';
  if (looksLikeMtrReport(clean)) return 'mtr-report';
  return null;
}

/**
 * Erkennt das Format und liest den Text ein. Wirft ParseError mit uebersetzbarem `code`.
 * Bei einer Sammeldatei wird nur der erste Trace geliefert – dafuer parseTraces() verwenden.
 */
export function parseTrace(text: string): Trace {
  const all = parseTraces(text);
  return all[0]!;
}

/** Wie parseTrace, liefert aber alle Traces (Sammeldatei des Tools: mehrere Ziele). */
export function parseTraces(text: string): Trace[] {
  const clean = text.replace(/^﻿/, '');
  if (clean.trim() === '') throw new ParseError('empty');
  const format = detectFormat(clean);
  switch (format) {
    case 'peerpressure': {
      const json = tryJson(clean);
      return looksLikePeerPressureBatch(json) ? parsePeerPressureBatch(json) : [parsePeerPressure(json)];
    }
    case 'mtr-json': return [parseMtrJson(tryJson(clean))];
    case 'winmtr': return [parseWinMtr(clean)];
    case 'pathping': return [parsePathping(clean)];
    case 'mtr-report': return [parseMtrReport(clean)];
    default: throw new ParseError('unknown_format');
  }
}
