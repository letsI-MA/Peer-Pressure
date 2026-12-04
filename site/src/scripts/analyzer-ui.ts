/**
 * Browser-Oberflaeche des Analyzers.
 *
 * Alles laeuft lokal. Einzige Ausnahme: der optionale Netz-Lookup bei RIPEstat,
 * der erst nach ausdruecklicher Zustimmung startet und vorher anzeigt, welche
 * Adressen gesendet werden.
 */
import {
  analyze,
  anonymize,
  createRipeStatLookup,
  DEFAULT_LABELS_DE,
  enrichTrace,
  formatMarkdown,
  formatText,
  hopLabel,
  lookupCandidates,
  networkDbFromJson,
  ParseError,
  parseTraces,
  type Analysis,
  type Finding,
  type HopAssessment,
  type IpLookup,
  type NetInfo,
  type NetworkEntry,
  type Trace,
} from '../analyzer/index.ts';
import networksJson from '../../../data/networks.json';
import projectConfig from '../../../project.config.json';
import { createT, fmtNum } from '../i18n/index.ts';
import sampleNoIcmp from '../../tests/fixtures/mtr-json-no-icmp.json?raw';
import sampleWlan from '../../tests/fixtures/mtr-r-wlan.txt?raw';
import samplePeering from '../../tests/fixtures/mtr-rwbz-peering.txt?raw';
import samplePathping from '../../tests/fixtures/pathping-de-peering.txt?raw';
import sampleOk from '../../tests/fixtures/winmtr-ok.txt?raw';
import sampleRateLimit from '../../tests/fixtures/winmtr-ratelimit.txt?raw';

const SAMPLES: Record<string, string> = {
  ok: sampleOk,
  ratelimit: sampleRateLimit,
  peering: samplePeering,
  wlan: sampleWlan,
  noicmp: sampleNoIcmp,
  pathping: samplePathping,
};

const t = createT('de');
const db = networkDbFromJson(networksJson as { networks: NetworkEntry[] });
const SVG_NS = 'http://www.w3.org/2000/svg';

interface State {
  traces: Trace[];
  ownIp: string;
  lookup: IpLookup | null;
  lookupMessage: string | null;
}
const state: State = { traces: [], ownIp: '', lookup: null, lookupMessage: null };

// ------------------------------------------------------------------ DOM-Helfer
type Child = Node | string | null | undefined | false;
function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | boolean | undefined> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children) if (c !== null && c !== undefined && c !== false) el.append(c);
  return el;
}
function s<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | number> = {},
  ...children: Array<SVGElement | string>
): SVGElementTagNameMap[K] {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  for (const c of children) el.append(c);
  return el;
}

// ------------------------------------------------------------------- Texte
const num = (v: unknown, digits = 1) => (typeof v === 'number' ? fmtNum(v, digits) : v == null ? '–' : String(v));

function netName(n: NetInfo | null | undefined): string {
  if (!n) return t('analyzer.unknownNet');
  if (n.name && n.asn) return `${n.name} (AS${n.asn})`;
  if (n.name) return n.name;
  return n.asn ? `AS${n.asn}` : t('analyzer.unknownNet');
}

function verdictText(a: Analysis): { title: string; text: string; cause: string | null } {
  const v = a.verdict;
  const params = {
    from: a.segment?.from ?? null,
    ispName: a.isp?.name ? ` (${a.isp.name})` : '',
    fromNet: netName(a.networks?.from),
    toNet: netName(a.networks?.to),
    net: netName(a.networks?.to),
  };
  let cause: string | null = null;
  if (a.cause === 'loss' && a.loss) cause = t('analyzer.cause.loss', { lossPct: num(a.loss.lossPct) });
  if (a.cause === 'jitter' && a.jitter) cause = t('analyzer.cause.jitter', { from: a.jitter.from });
  return { title: t(`analyzer.verdict.${v}.title`), text: t(`analyzer.verdict.${v}.text`, params), cause };
}

function sourcesList(sources: Array<{ url: string; title?: string; date: string }>): HTMLElement | null {
  if (!sources.length) return null;
  return h(
    'span',
    { class: 'sources' },
    `${t('analyzer.finding.sources')}: `,
    ...sources.flatMap((src, i) => [
      i > 0 ? ', ' : '',
      h('a', { href: src.url, rel: 'noopener noreferrer', target: '_blank' }, `${src.title ?? new URL(src.url).hostname} (${src.date})`),
    ]),
  );
}

function findingNode(f: Finding): HTMLElement {
  const p = f.params;
  const hops = f.hops?.join(', ') ?? '';
  let text: string;
  const extra: Child[] = [];
  switch (f.code) {
    case 'jitter': {
      const detail =
        p.stdev != null
          ? t('analyzer.finding.jitterStdev', { stdev: num(p.stdev) })
          : p.spread != null
            ? t('analyzer.finding.jitterSpread', { spread: num(p.spread) })
            : '';
      text = t('analyzer.finding.jitter', { level: t(`analyzer.finding.jitterLevel.${p.level}`), from: p.from, detail });
      break;
    }
    case 'target_network': {
      text = t('analyzer.finding.target_network', { name: p.name, type: t(`analyzer.netType.${p.type}`) });
      const entry = typeof p.network === 'string' ? db.entry(p.network) : undefined;
      if (p.asnStatus === 'unverified') extra.push(' ', t('analyzer.finding.target_network_unverified'));
      if (entry?.notes?.de) extra.push(' ', entry.notes.de);
      if (entry?.sources?.length) extra.push(' ', sourcesList(entry.sources));
      break;
    }
    case 'known_issue': {
      const net = typeof p.network === 'string' ? db.entry(p.network)?.name ?? p.network : '';
      const other = typeof p.with === 'string' ? db.entry(p.with)?.name ?? p.with : null;
      text = t('analyzer.finding.known_issue', {
        network: net,
        with: other ? t('analyzer.finding.known_issue_with', { other }) : '',
      });
      if (f.issue) {
        extra.push(' ', f.issue.summary.de ?? Object.values(f.issue.summary)[0] ?? '', ' ', sourcesList(f.issue.sources));
      }
      break;
    }
    default: {
      const formatted: Record<string, string> = { hops };
      for (const [k, v] of Object.entries(p)) formatted[k] = num(v);
      text = t(`analyzer.finding.${f.code}`, formatted);
    }
  }
  return h('li', { class: `finding is-${f.severity}` }, h('span', { class: `badge is-${badgeClass(f.severity)}` }, t(`analyzer.severity.${f.severity}`)), ' ', text, ...extra);
}

const badgeClass = (sev: string) => (sev === 'ok' ? 'ok' : sev === 'info' ? 'info' : sev === 'warn' ? 'warn' : 'bad');

// ------------------------------------------------------------------- Grafik
function chart(trace: Trace, a: Analysis): SVGSVGElement {
  const W = 760;
  const H = 240;
  const pad = { l: 44, r: 52, t: 18, b: 34 };
  const n = trace.hops.length;
  const step = (W - pad.l - pad.r) / Math.max(n, 1);
  const plotH = H - pad.t - pad.b;
  const maxLoss = Math.max(10, ...trace.hops.map((h) => (h.noReply ? 0 : h.lossPct)));
  const lossMax = Math.ceil(maxLoss / 10) * 10;
  const maxAvg = Math.max(10, ...trace.hops.map((h) => h.avg ?? 0));
  const avgMax = Math.ceil((maxAvg * 1.15) / 10) * 10;
  const yLoss = (v: number) => pad.t + plotH - (v / lossMax) * plotH;
  const yAvg = (v: number) => pad.t + plotH - (v / avgMax) * plotH;
  const xOf = (i: number) => pad.l + step * i + step / 2;

  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', class: 'hop-chart' });
  svg.append(s('title', {}, t('analyzer.chartTitle')), s('desc', {}, t('analyzer.chartDesc')));

  // Problemabschnitt hinterlegen
  if (a.segment) {
    const i0 = trace.hops.findIndex((h) => h.n === a.segment!.from);
    const i1 = trace.hops.findIndex((h) => h.n === a.segment!.to);
    if (i0 >= 0 && i1 >= 0) {
      svg.append(s('rect', { x: pad.l + step * i0, y: pad.t - 6, width: step * (i1 - i0 + 1), height: plotH + 6, rx: 6, class: 'svg-zone-bad' }));
    }
  }
  // Achsen + Hilfslinien
  for (const frac of [0, 0.5, 1]) {
    const y = pad.t + plotH - frac * plotH;
    svg.append(s('line', { x1: pad.l, x2: W - pad.r, y1: y, y2: y, class: 'svg-line chart-grid' }));
    svg.append(s('text', { x: pad.l - 6, y: y + 4, 'text-anchor': 'end', class: 'svg-muted', 'font-size': 11 }, `${Math.round(lossMax * frac)} %`));
    svg.append(s('text', { x: W - pad.r + 6, y: y + 4, class: 'svg-muted', 'font-size': 11 }, `${Math.round(avgMax * frac)} ms`));
  }
  // Balken (Verlust)
  trace.hops.forEach((hop, i) => {
    const as = a.hops[i];
    const bw = Math.min(28, step * 0.6);
    const x = xOf(i) - bw / 2;
    const cls = as?.loss === 'persistent' ? 'svg-bad' : as?.loss === 'ratelimit' ? 'svg-warn' : 'svg-ok';
    if (as?.loss === 'silent') {
      svg.append(s('text', { x: xOf(i), y: pad.t + plotH - 4, 'text-anchor': 'middle', class: 'svg-muted', 'font-size': 13 }, '?'));
    } else {
      const v = hop.lossPct;
      const y = yLoss(v);
      svg.append(s('rect', { x, y: Math.min(y, pad.t + plotH - 2), width: bw, height: Math.max(pad.t + plotH - y, 2), rx: 2, class: cls }));
    }
    svg.append(s('text', { x: xOf(i), y: H - pad.b + 16, 'text-anchor': 'middle', class: 'svg-muted', 'font-size': 11 }, String(hop.n)));
  });
  // Linie (Latenz)
  const pts = trace.hops
    .map((hop, i) => (hop.avg !== null && !hop.noReply ? `${xOf(i).toFixed(1)},${yAvg(hop.avg).toFixed(1)}` : null))
    .filter((p): p is string => p !== null);
  if (pts.length > 1) svg.append(s('polyline', { points: pts.join(' '), class: 'svg-accent-stroke', 'stroke-width': 2.5, 'stroke-linejoin': 'round' }));
  for (const p of pts) {
    const [cx, cy] = p.split(',');
    svg.append(s('circle', { cx: cx!, cy: cy!, r: 3.5, class: 'svg-accent' }));
  }
  // Legende
  svg.append(
    s('rect', { x: pad.l, y: H - 12, width: 10, height: 10, rx: 2, class: 'svg-bad' }),
    s('text', { x: pad.l + 14, y: H - 3, class: 'svg-muted', 'font-size': 11 }, t('analyzer.chartLoss')),
    s('circle', { cx: pad.l + 110, cy: H - 7, r: 4, class: 'svg-accent' }),
    s('text', { x: pad.l + 120, y: H - 3, class: 'svg-muted', 'font-size': 11 }, t('analyzer.chartLatency')),
  );
  return svg;
}

// ------------------------------------------------------------------- Tabelle
function hopTable(trace: Trace, a: Analysis): HTMLElement {
  const hasStdev = trace.hops.some((x) => x.stdev !== null);
  const hasBW = trace.hops.some((x) => x.best !== null || x.worst !== null);
  const cols = [
    ['hop', 'num'],
    ['host', ''],
    ['net', ''],
    ['loss', 'num'],
    ['sent', 'num'],
    ...(hasBW ? [['best', 'num']] : []),
    ['avg', 'num'],
    ...(hasBW ? [['worst', 'num']] : []),
    ...(hasStdev ? [['stdev', 'num']] : []),
    ['rating', ''],
  ] as Array<[string, string]>;

  const head = h('tr', {}, ...cols.map(([k, c]) => h('th', { scope: 'col', class: c || undefined }, t(`analyzer.col.${k}`))));
  const rows = trace.hops.map((hop, i) => {
    const as: HopAssessment | undefined = a.hops[i];
    const inSeg = a.segment && hop.n >= a.segment.from && hop.n <= a.segment.to;
    const role = as ? t(`analyzer.role.${as.role}`) : '';
    const cells: Record<string, Child[]> = {
      hop: [String(hop.n)],
      host: [h('span', { class: 'host' }, hopLabel(hop, DEFAULT_LABELS_DE)), role ? h('span', { class: 'badge is-accent' }, role) : null],
      net: [as?.net ? netName(as.net) : '–'],
      loss: [hop.noReply ? '–' : `${fmtNum(hop.lossPct)} %`],
      sent: [hop.sent === null ? '–' : String(hop.sent)],
      best: [num(hop.best)],
      avg: [num(hop.avg)],
      worst: [num(hop.worst)],
      stdev: [num(hop.stdev)],
      rating: [
        as
          ? h(
              'span',
              { class: `badge is-${as.loss === 'persistent' ? 'bad' : as.loss === 'ratelimit' ? 'warn' : as.loss === 'silent' ? 'info' : 'ok'}` },
              t(`analyzer.hopLoss.${as.loss}`),
            )
          : null,
      ],
    };
    return h(
      'tr',
      { class: inSeg ? 'row-problem' : undefined },
      ...cols.map(([k, c]) => (k === 'hop' ? h('th', { scope: 'row', class: c }, ...cells[k]!) : h('td', { class: c || undefined }, ...cells[k]!))),
    );
  });
  return h(
    'div',
    { class: 'table-wrap' },
    h('table', { class: 'hop-table' }, h('caption', {}, t('analyzer.tableCaption')), h('thead', {}, head), h('tbody', {}, ...rows)),
  );
}

// ------------------------------------------------------------------- Ergebnis
function traceSection(trace: Trace, index: number, total: number): HTMLElement {
  const a = analyze(trace, { networks: db });
  const v = verdictText(a);
  const sev = a.severity === 'ok' ? 'ok' : a.severity === 'info' ? 'info' : a.severity === 'warn' ? 'warn' : 'bad';
  const target = trace.target ?? trace.targetIp ?? '?';
  const role = trace.meta.targetRole === 'reference' ? t('analyzer.roleReference') : trace.meta.targetRole === 'game' ? t('analyzer.roleGame') : null;

  return h(
    'section',
    { class: 'trace-result' },
    total > 1 ? h('h3', {}, t('analyzer.traceHeading', { n: index + 1, target }), role ? ` – ${role}` : '') : null,
    h('p', { class: 'hint' }, t('analyzer.detected', { format: t(`analyzer.formats.${trace.format}`) }), ' · ', target),
    h(
      'div',
      { class: `verdict callout is-${sev}` },
      h('p', { class: 'callout-title' }, h('span', { class: `badge is-${sev}` }, t(`analyzer.severity.${a.severity}`)), ' ', v.title),
      h('p', {}, v.text),
      v.cause ? h('p', {}, v.cause) : null,
    ),
    a.findings.length ? h('ul', { class: 'findings' }, ...a.findings.map(findingNode)) : null,
    h('figure', { class: 'diagram' }, chart(trace, a), h('figcaption', {}, t('analyzer.chartDesc'))),
    hopTable(trace, a),
  );
}

function summaryLines(trace: Trace): string[] {
  const a = analyze(trace, { networks: db });
  const v = verdictText(a);
  return [`${v.title}: ${v.text}`, ...(v.cause ? [v.cause] : [])];
}

function lookupBox(): HTMLElement | null {
  const ips = [...new Set(state.traces.flatMap((tr) => lookupCandidates(tr, db, { exclude: [state.ownIp] })))];
  if (state.lookupMessage) {
    return h('div', { class: 'callout is-info' }, h('p', {}, state.lookupMessage));
  }
  if (ips.length === 0) return null;
  const ownIpInput = h('input', { type: 'text', id: 'own-ip', inputmode: 'decimal', autocomplete: 'off', value: state.ownIp });
  const list = h('ul', { class: 'ip-list' }, ...ips.map((ip) => h('li', {}, h('code', {}, ip))));
  const btn = h('button', { type: 'button', class: 'btn btn-small' }, t('analyzer.lookup.consent'));
  const box = h(
    'section',
    { class: 'card lookup-box', 'aria-labelledby': 'lookup-title' },
    h('h2', { id: 'lookup-title' }, t('analyzer.lookup.heading')),
    h('p', {}, t('analyzer.lookup.text', { count: ips.length })),
    h('p', {}, t('analyzer.lookup.whatIsSent')),
    list,
    h('p', { class: 'hint' }, t('analyzer.lookup.neverSent')),
    h('div', { class: 'field' }, h('label', { for: 'own-ip' }, t('analyzer.lookup.ownIpLabel')), ownIpInput),
    h('div', { class: 'btn-row' }, btn),
  );
  // Eigene IP sofort aus der Liste nehmen, sobald sie eingetragen wird.
  ownIpInput.addEventListener('change', () => {
    state.ownIp = ownIpInput.value.trim();
    render();
  });
  btn.addEventListener('click', async () => {
    state.ownIp = ownIpInput.value.trim();
    btn.disabled = true;
    btn.textContent = t('analyzer.lookup.running');
    state.lookup ??= createRipeStatLookup();
    let ok = 0;
    let total = 0;
    const exclude = state.ownIp ? [state.ownIp] : [];
    const enriched: Trace[] = [];
    for (const tr of state.traces) {
      const res = await enrichTrace(tr, db, state.lookup, { exclude });
      total += res.queried.length;
      ok += res.queried.length - res.failed.length;
      enriched.push(res.trace);
    }
    state.traces = enriched;
    state.lookupMessage = t('analyzer.lookup.done', { ok, total });
    render();
  });
  return box;
}

function shareBox(): HTMLElement {
  const footer = t('analyzer.share.footer', { name: projectConfig.name, url: `${projectConfig.siteUrl}${projectConfig.basePath}` });
  const out = h('div', { class: 'share-output', hidden: true });
  const btn = h('button', { type: 'button', class: 'btn btn-small' }, t('analyzer.share.anonymize'));
  btn.addEventListener('click', () => {
    const anon = state.traces.map((tr) => anonymize(tr, { publicIp: state.ownIp || null }));
    // Zusammenfassung aus dem Original (gleiche Aussage, aber ohne private Hostnamen im Text).
    const text = anon.map((tr, i) => formatText(tr, { summary: summaryLines(state.traces[i]!) })).join('\n') + `\n${footer}\n`;
    const md = anon.map((tr, i) => formatMarkdown(tr, { summary: summaryLines(state.traces[i]!) })).join('\n') + `\n_${footer}_\n`;
    out.replaceChildren(outputField('share-text', t('analyzer.share.asText'), text), outputField('share-md', t('analyzer.share.asMarkdown'), md));
    out.hidden = false;
  });
  return h(
    'section',
    { class: 'card share-box', 'aria-labelledby': 'share-title' },
    h('h2', { id: 'share-title' }, t('analyzer.share.heading')),
    h('p', {}, t('analyzer.share.text')),
    h('div', { class: 'btn-row' }, btn),
    out,
  );
}

function outputField(id: string, label: string, value: string): HTMLElement {
  const area = h('textarea', { id, rows: '10', readonly: true, spellcheck: 'false' });
  area.value = value;
  const copy = h('button', { type: 'button', class: 'btn btn-secondary btn-small' }, t('analyzer.share.copy'));
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(area.value);
    } catch {
      area.select();
      document.execCommand('copy');
    }
    copy.textContent = t('analyzer.share.copied');
    setTimeout(() => (copy.textContent = t('analyzer.share.copy')), 1800);
  });
  return h('div', { class: 'field' }, h('div', { class: 'field-head' }, h('label', { for: id }, label), copy), area);
}

// Eingabe und Ergebnis wechseln sich ab: Nach der Auswertung verschwindet die Eingabekarte,
// ueber die Buttons im Ergebnis kommt man zurueck.
function showInput(focus: boolean) {
  const form = document.getElementById('analyzer-form') as HTMLFormElement | null;
  const results = document.getElementById('analyzer-results');
  if (results) results.hidden = true;
  if (!form) return;
  form.hidden = false;
  if (focus) {
    form.scrollIntoView({ block: 'start' });
    (document.getElementById('trace-input') as HTMLTextAreaElement | null)?.focus({ preventScroll: true });
  }
}

function resultControls(): HTMLElement {
  const again = h('button', { type: 'button', class: 'btn' }, t('analyzer.newAnalysis'));
  again.addEventListener('click', () => {
    (document.getElementById('analyzer-form') as HTMLFormElement | null)?.reset();
    if (location.hash.startsWith('#beispiel=')) history.replaceState(null, '', location.pathname + location.search);
    showInput(true);
  });
  const edit = h('button', { type: 'button', class: 'btn btn-secondary' }, t('analyzer.editInput'));
  edit.addEventListener('click', () => showInput(true));
  return h('div', { class: 'btn-row results-controls' }, again, edit);
}

function render() {
  const results = document.getElementById('analyzer-results');
  if (!results) return;
  const lookup = lookupBox();
  results.replaceChildren(
    h('div', { class: 'results-head' }, h('h2', { id: 'result-title' }, t('analyzer.resultHeading')), resultControls()),
    ...state.traces.map((tr, i) => traceSection(tr, i, state.traces.length)),
    ...(lookup ? [lookup] : []),
    shareBox(),
    resultControls(),
  );
  const form = document.getElementById('analyzer-form');
  if (form) form.hidden = true;
  results.hidden = false;
}

function showError(msg: string | null) {
  const el = document.getElementById('analyzer-error');
  if (!el) return;
  el.textContent = msg ?? '';
  el.hidden = !msg;
}

function run(text: string) {
  showError(null);
  try {
    state.traces = parseTraces(text);
    state.lookupMessage = null;
    render();
    const results = document.getElementById('analyzer-results');
    results?.focus({ preventScroll: true });
    results?.scrollIntoView({ block: 'start' });
  } catch (e) {
    const code = e instanceof ParseError ? e.code : 'invalid';
    showInput(false);
    showError(t(`analyzer.error.${code}`));
  }
}

export function initAnalyzer() {
  const form = document.getElementById('analyzer-form') as HTMLFormElement | null;
  const input = document.getElementById('trace-input') as HTMLTextAreaElement | null;
  const file = document.getElementById('trace-file') as HTMLInputElement | null;
  const sample = document.getElementById('trace-sample') as HTMLSelectElement | null;
  if (!form || !input || !file || !sample) return;

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    run(input.value);
  });
  form.addEventListener('reset', () => {
    showError(null);
    state.traces = [];
    const results = document.getElementById('analyzer-results');
    if (results) {
      results.hidden = true;
      results.replaceChildren();
    }
  });
  file.addEventListener('change', async () => {
    const f = file.files?.[0];
    if (!f) return;
    try {
      // Datei wird nur lokal gelesen (File API), nicht hochgeladen.
      input.value = await f.text();
      run(input.value);
    } catch {
      showError(t('analyzer.error.file'));
    }
  });
  const loadSample = (key: string) => {
    const text = SAMPLES[key];
    if (!text) return;
    sample.value = key;
    input.value = text;
    run(text);
  };
  sample.addEventListener('change', () => loadSample(sample.value));

  // Beispiele per Link aufrufbar: /analyzer/#beispiel=peering (nur eingebaute Beispiele, keine fremden Daten).
  const fromHash = () => {
    const m = /^#beispiel=([a-z]+)$/.exec(location.hash);
    if (m?.[1]) loadSample(m[1]);
  };
  window.addEventListener('hashchange', fromHash);
  fromHash();
}
