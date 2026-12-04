/**
 * Formaterkennung und gemeinsamer Einstieg: parseTrace(text) -> Trace.
 */
import { ParseError, type Trace, type TraceFormat } from '../model.ts';
import { looksLikeMtrJson, parseMtrJson } from './mtr-json.ts';
import { looksLikeMtrReport, parseMtrReport } from './mtr-report.ts';
import { looksLikePathping, parsePathping } from './pathping.ts';
import { looksLikePeerPressure, parsePeerPressure } from './peerpressure.ts';
import { looksLikeWinMtr, parseWinMtr } from './winmtr.ts';

export { parseMtrJson, parseMtrReport, parsePathping, parsePeerPressure, parseWinMtr };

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
    if (looksLikePeerPressure(json)) return 'peerpressure';
    if (looksLikeMtrJson(json)) return 'mtr-json';
    return null;
  }
  if (looksLikeWinMtr(clean)) return 'winmtr';
  if (looksLikePathping(clean)) return 'pathping';
  if (looksLikeMtrReport(clean)) return 'mtr-report';
  return null;
}

/** Erkennt das Format und liest den Text ein. Wirft ParseError mit uebersetzbarem `code`. */
export function parseTrace(text: string): Trace {
  const clean = text.replace(/^﻿/, '');
  if (clean.trim() === '') throw new ParseError('empty');
  const format = detectFormat(clean);
  switch (format) {
    case 'peerpressure': return parsePeerPressure(tryJson(clean));
    case 'mtr-json': return parseMtrJson(tryJson(clean));
    case 'winmtr': return parseWinMtr(clean);
    case 'pathping': return parsePathping(clean);
    case 'mtr-report': return parseMtrReport(clean);
    default: throw new ParseError('unknown_format');
  }
}
