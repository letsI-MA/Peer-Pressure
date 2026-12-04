/**
 * Ausgabe eines Traces als Text-Tabelle (Foren mit Code-Bloecken) oder Markdown.
 * Beschriftungen sind uebergebbar, damit die UI sie uebersetzen kann.
 */
import type { Hop, Trace } from './model.ts';

export interface FormatLabels {
  hop: string;
  host: string;
  as: string;
  loss: string;
  sent: string;
  recv: string;
  best: string;
  avg: string;
  worst: string;
  stdev: string;
  noReply: string;
  private: string;
  isp: string;
  self: string;
  target: string;
  source: string;
  started: string;
  anonymized: string;
}

export const DEFAULT_LABELS_DE: FormatLabels = {
  hop: 'Hop',
  host: 'Host',
  as: 'AS',
  loss: 'Verlust',
  sent: 'Gesendet',
  recv: 'Empfangen',
  best: 'Best',
  avg: 'Avg',
  worst: 'Worst',
  stdev: 'StDev',
  noReply: '???',
  private: '[Heimnetz]',
  isp: '[Provider]',
  self: '[eigene IP]',
  target: 'Ziel',
  source: 'Format',
  started: 'Start',
  anonymized: 'anonymisiert',
};

export interface FormatOptions {
  labels?: Partial<FormatLabels>;
  /** Zusaetzliche Zeilen unter der Tabelle (z. B. Auswertung im Klartext). */
  summary?: string[];
  /** Fusszeile, z. B. "Ausgewertet mit PeerPressure". */
  footer?: string;
}

export function hopLabel(h: Hop, L: FormatLabels): string {
  if (h.redacted === 'private') return L.private;
  if (h.redacted === 'self') return L.self;
  if (h.redacted === 'isp') return h.ip ? `${L.isp} ${h.ip}` : L.isp;
  if (h.noReply) return L.noReply;
  if (h.host && h.ip) return `${h.host} (${h.ip})`;
  return h.host ?? h.ip ?? L.noReply;
}

const fmt = (v: number | null, digits = 1): string => (v === null ? '-' : v.toFixed(digits));

interface Column {
  title: string;
  align: 'left' | 'right';
  value: (h: Hop) => string;
}

function columns(trace: Trace, L: FormatLabels): Column[] {
  const hasAs = trace.hops.some((h) => h.asn !== null);
  const hasStdev = trace.hops.some((h) => h.stdev !== null);
  const hasBestWorst = trace.hops.some((h) => h.best !== null || h.worst !== null);
  const cols: Column[] = [
    { title: L.hop, align: 'right', value: (h) => String(h.n) },
    { title: L.host, align: 'left', value: (h) => hopLabel(h, L) },
  ];
  if (hasAs) cols.push({ title: L.as, align: 'left', value: (h) => (h.asn !== null ? `AS${h.asn}` : '') });
  cols.push(
    { title: L.loss, align: 'right', value: (h) => `${h.lossPct.toFixed(1)}%` },
    { title: L.sent, align: 'right', value: (h) => (h.sent === null ? '-' : String(h.sent)) },
  );
  if (hasBestWorst) cols.push({ title: L.best, align: 'right', value: (h) => fmt(h.best) });
  cols.push({ title: L.avg, align: 'right', value: (h) => fmt(h.avg) });
  if (hasBestWorst) cols.push({ title: L.worst, align: 'right', value: (h) => fmt(h.worst) });
  if (hasStdev) cols.push({ title: L.stdev, align: 'right', value: (h) => fmt(h.stdev) });
  return cols;
}

function headerLines(trace: Trace, L: FormatLabels): string[] {
  const parts = [`${L.target}: ${trace.target ?? trace.targetIp ?? '?'}`, `${L.source}: ${trace.format}`];
  if (trace.startedAt) parts.push(`${L.started}: ${trace.startedAt}`);
  if (trace.meta.anonymized === true) parts.push(L.anonymized);
  const lines = [parts.join(' | ')];
  if (trace.tcp) {
    const t = trace.tcp;
    lines.push(`TCP :${t.port}  ${t.ok}/${t.sent} ok, ${L.loss} ${t.lossPct.toFixed(1)}%, ${L.avg} ${fmt(t.avg)} ms`);
  }
  return lines;
}

export function formatText(trace: Trace, opts: FormatOptions = {}): string {
  const L = { ...DEFAULT_LABELS_DE, ...opts.labels };
  const cols = columns(trace, L);
  const rows = trace.hops.map((h) => cols.map((c) => c.value(h)));
  const widths = cols.map((c, i) => Math.max(c.title.length, ...rows.map((r) => r[i]!.length)));
  const line = (cells: string[]) =>
    cells
      .map((cell, i) => (cols[i]!.align === 'right' ? cell.padStart(widths[i]!) : cell.padEnd(widths[i]!)))
      .join('  ')
      .trimEnd();

  const out = [...headerLines(trace, L), '', line(cols.map((c) => c.title))];
  out.push(widths.map((w) => '-'.repeat(w)).join('  '));
  for (const r of rows) out.push(line(r));
  if (opts.summary?.length) out.push('', ...opts.summary);
  if (opts.footer) out.push('', opts.footer);
  return out.join('\n') + '\n';
}

const mdEscape = (s: string): string => s.replace(/\|/g, '\\|').replace(/([*_`[\]])/g, '\\$1');

export function formatMarkdown(trace: Trace, opts: FormatOptions = {}): string {
  const L = { ...DEFAULT_LABELS_DE, ...opts.labels };
  const cols = columns(trace, L);
  const out = headerLines(trace, L).map((l) => `**${mdEscape(l)}**  `);
  out.push('');
  out.push(`| ${cols.map((c) => mdEscape(c.title)).join(' | ')} |`);
  out.push(`|${cols.map((c) => (c.align === 'right' ? '---:' : ':---')).join('|')}|`);
  for (const h of trace.hops) out.push(`| ${cols.map((c) => mdEscape(c.value(h))).join(' | ')} |`);
  if (opts.summary?.length) out.push('', ...opts.summary.map((s) => `- ${mdEscape(s)}`));
  if (opts.footer) out.push('', `_${mdEscape(opts.footer)}_`);
  return out.join('\n') + '\n';
}
