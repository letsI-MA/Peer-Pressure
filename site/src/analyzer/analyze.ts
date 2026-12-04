/**
 * Auswertung eines Traces.
 *
 * Wichtigste Regel: Nur Verlust, der ab einem Hop BIS ZUM ZIEL anhaelt, ist
 * echter Verlust. Verlust an einem Zwischen-Hop, der danach wieder
 * verschwindet, ist fast immer ICMP-Rate-Limiting des Routers (harmlos).
 *
 * Das Ergebnis enthaelt nur Codes und Zahlen, keine Texte – die UI uebersetzt
 * sie (i18n). Siehe docs/analyzer.md.
 */
import { classifyIp, isLocalIp } from './ip.ts';
import type { Hop, Trace } from './model.ts';
import type { NetInfo, NetworkDb, NetworkIssue } from './networks.ts';
import { round1 } from './util.ts';

/** Alle Schwellwerte an einer Stelle, damit sie leicht angepasst werden koennen. */
export const THRESHOLDS = {
  /** Ab so viel Prozent Verlust gilt ein Hop als "mit Verlust". */
  lossMin: 2,
  /** Ab so viel Prozent Verlust am Ziel ist es ein deutliches Problem. */
  lossBad: 5,
  /** Ein Hop gehoert zur Verlustkette, wenn er mind. diesen Anteil des Ziel-Verlusts zeigt. */
  chainFactor: 0.5,
  /** Weniger gesendete Pakete -> Ergebnis statistisch unsicher. */
  fewSamples: 50,
  /** Jitter ueber Standardabweichung (ms). */
  stdevMedium: 5,
  stdevHigh: 15,
  /** Jitter ueber Abstand Worst-Avg (ms), falls keine StDev vorhanden. */
  spreadMedium: 30,
  spreadHigh: 80,
  /** Auffaellige Werte am eigenen Router (WLAN-Hinweis). */
  homeAvg: 5,
  homeWorst: 50,
  homeStdev: 5,
} as const;

export type Verdict =
  | 'ok'
  | 'home'
  | 'isp'
  | 'handover'
  | 'transit'
  | 'target-network'
  | 'unlocalized'
  | 'target-no-icmp';

export type Severity = 'ok' | 'info' | 'warn' | 'bad';
export type HopRole = 'home' | 'isp' | 'other' | 'target';
export type HopLoss = 'none' | 'ratelimit' | 'persistent' | 'silent';
export type JitterLevel = 'low' | 'medium' | 'high';

export type FindingCode =
  | 'persistent_loss'
  | 'ratelimit'
  | 'silent_hops'
  | 'target_no_icmp'
  | 'loss_only_at_target'
  | 'jitter'
  | 'home_latency'
  | 'few_samples'
  | 'tcp_ok'
  | 'tcp_loss'
  | 'no_as_info'
  | 'target_network'
  | 'known_issue';

export interface Finding {
  code: FindingCode;
  severity: Severity;
  /** Betroffene Hop-Nummern, falls zutreffend. */
  hops?: number[];
  params: Record<string, string | number | null>;
  /** Bei 'known_issue': der Eintrag aus networks.json (mit Quellen). */
  issue?: NetworkIssue;
}

export interface HopAssessment {
  n: number;
  role: HopRole;
  net: NetInfo | null;
  loss: HopLoss;
  jitter: JitterLevel | null;
}

/** Abschnitt von Hop `from` bis Hop `to` (Hop-Nummern, nicht Indizes). */
export interface Segment {
  from: number;
  to: number;
}

export interface Analysis {
  verdict: Verdict;
  severity: Severity;
  /** Was das Urteil ausgeloest hat. */
  cause: 'loss' | 'jitter' | null;
  targetResponds: boolean;
  /** Letzter auswertbarer Hop (Ziel oder letzter antwortender Hop). */
  endHop: number | null;
  loss: (Segment & { lossPct: number }) | null;
  jitter: (Segment & { level: JitterLevel; stdev: number | null; spread: number | null }) | null;
  /** Hervorzuhebender Problemabschnitt. */
  segment: Segment | null;
  /** Bei verdict 'handover': Netz davor/danach. Bei 'transit'/'target-network': betroffenes Netz in `to`. */
  networks: { from: NetInfo | null; to: NetInfo | null } | null;
  /** Netz des eigenen Providers, falls erkennbar. */
  isp: NetInfo | null;
  findings: Finding[];
  hops: HopAssessment[];
}

export interface AnalyzeOptions {
  networks?: NetworkDb;
}

const JITTER_RANK: Record<JitterLevel, number> = { low: 0, medium: 1, high: 2 };
const SEVERITY_RANK: Record<Severity, number> = { ok: 0, info: 1, warn: 2, bad: 3 };

/** Typische Namen von Heimroutern, wenn nur der Hostname bekannt ist (z. B. WinMTR). */
const LOCAL_HOST = /(^[^.]+$)|(\.(box|lan|local|home|home\.arpa|internal|localdomain|ip)$)|^(speedport|easy\.?box|router)\b/i;

/** Hat der Hop ueberhaupt geantwortet? */
export function responds(h: Hop): boolean {
  if (h.noReply) return false;
  if (h.recv !== null) return h.recv > 0;
  return h.lossPct < 100;
}

export function hopJitter(h: Hop): JitterLevel | null {
  if (!responds(h) || h.avg === null) return null;
  const T = THRESHOLDS;
  if (h.stdev !== null) {
    if (h.stdev >= T.stdevHigh) return 'high';
    if (h.stdev >= T.stdevMedium) return 'medium';
    return 'low';
  }
  if (h.worst !== null) {
    const spread = h.worst - h.avg;
    if (spread >= T.spreadHigh) return 'high';
    if (spread >= T.spreadMedium) return 'medium';
    return 'low';
  }
  return null;
}

export function analyze(trace: Trace, opts: AnalyzeOptions = {}): Analysis {
  const T = THRESHOLDS;
  const hops = [...trace.hops].sort((a, b) => a.n - b.n);
  const count = hops.length;
  const nets = hops.map((h) => opts.networks?.resolve(h) ?? null);
  const ok = hops.map(responds);
  const hopNo = (i: number): number => hops[i]?.n ?? i + 1;

  // ---------------------------------------------------------------- Rollen
  // Heimnetz: fuehrende Hops mit privater IP (oder typischem Router-Namen).
  let homeEnd = 0;
  for (let i = 0; i < count; i++) {
    const h = hops[i]!;
    const local =
      isLocalIp(h.ip) ||
      (h.ip === null && h.host !== null && LOCAL_HOST.test(h.host)) ||
      (i === 0 && h.noReply);
    if (!local) break;
    homeEnd = i + 1;
  }

  // Provider: Netz des ersten oeffentlichen, antwortenden Hops nach dem Heimnetz.
  let firstPub = -1;
  for (let i = homeEnd; i < count; i++) {
    if (ok[i] && classifyIp(hops[i]!.ip) !== 'cgnat') {
      firstPub = i;
      break;
    }
  }
  const ispNet = firstPub >= 0 ? nets[firstPub] ?? null : null;
  const inIsp = hops.map((h, i) => {
    if (i < homeEnd) return false;
    if (classifyIp(h.ip) === 'cgnat') return true;
    if (ispNet) return nets[i]?.key === ispNet.key;
    return i === firstPub;
  });
  // Hops ohne Netz-Info zwischen zwei Provider-Hops gehoeren auch zum Provider.
  if (ispNet) {
    for (let i = homeEnd; i < count; i++) {
      if (inIsp[i] || nets[i]) continue;
      const before = findIndex(i - 1, -1, (k) => inIsp[k] === true || nets[k] !== null);
      const after = findIndex(i + 1, 1, (k) => inIsp[k] === true || nets[k] !== null);
      if (before >= 0 && after >= 0 && inIsp[before] && inIsp[after]) inIsp[i] = true;
    }
  }
  const roles: HopRole[] = hops.map((_, i) => {
    if (i < homeEnd) return 'home';
    if (i === count - 1) return 'target';
    return inIsp[i] ? 'isp' : 'other';
  });

  function findIndex(start: number, step: 1 | -1, pred: (k: number) => boolean): number {
    for (let k = start; k >= 0 && k < count; k += step) if (pred(k)) return k;
    return -1;
  }
  const prevResponding = (i: number): number => findIndex(i - 1, -1, (k) => ok[k] === true);

  // ------------------------------------------------------------ Endpunkt
  const targetResponds = count > 0 && ok[count - 1] === true;
  const endIdx = targetResponds ? count - 1 : findIndex(count - 1, -1, (k) => ok[k] === true);
  const targetNet = targetResponds ? nets[count - 1] ?? null : null;

  // ------------------------------------------------------- Verlustkette
  let lossStart = -1;
  let need: number = T.lossMin;
  const endLoss = endIdx >= 0 ? hops[endIdx]!.lossPct : 0;
  if (endIdx >= 0 && endLoss >= T.lossMin) {
    need = Math.max(T.lossMin, endLoss * T.chainFactor);
    lossStart = endIdx;
    for (let i = endIdx - 1; i >= 0; i--) {
      if (!ok[i]) continue; // stumme Hops unterbrechen die Kette nicht
      if (hops[i]!.lossPct >= need) lossStart = i;
      else break;
    }
  }

  // -------------------------------------------------------- Jitterkette
  const endJitter = endIdx >= 0 ? hopJitter(hops[endIdx]!) : null;
  let jitterStart = -1;
  if (endJitter && endJitter !== 'low') {
    jitterStart = endIdx;
    for (let i = endIdx - 1; i >= 0; i--) {
      const lv = hopJitter(hops[i]!);
      if (lv === null) continue;
      if (JITTER_RANK[lv] >= JITTER_RANK.medium) jitterStart = i;
      else break;
    }
  }

  // ------------------------------------------------- Hop-Bewertungen
  const assessments: HopAssessment[] = hops.map((h, i) => {
    let loss: HopLoss = 'none';
    if (!ok[i]) loss = 'silent';
    else if (lossStart >= 0 && i >= lossStart && i <= endIdx && h.lossPct >= need) loss = 'persistent';
    else if (h.lossPct >= T.lossMin) loss = 'ratelimit';
    return { n: h.n, role: roles[i]!, net: nets[i] ?? null, loss, jitter: hopJitter(h) };
  });

  // ------------------------------------------------------ Lokalisierung
  type Loc = { verdict: Verdict; from: NetInfo | null; to: NetInfo | null };
  function localize(s: number): Loc {
    const p = prevResponding(s);
    const netS = nets[s] ?? null;
    const netP = p >= 0 ? nets[p] ?? null : null;
    if (roles[s] === 'home') return { verdict: 'home', from: null, to: null };
    if (p < 0 || roles[p] === 'home') return { verdict: 'isp', from: null, to: ispNet };
    if (netS && netP && netS.key !== netP.key) return { verdict: 'handover', from: netP, to: netS };
    if (inIsp[s]) return { verdict: 'isp', from: null, to: ispNet };
    if (inIsp[p]) return { verdict: 'handover', from: netP ?? ispNet, to: netS };
    if (netS && targetNet && netS.key === targetNet.key) return { verdict: 'target-network', from: null, to: netS };
    if (netS) return { verdict: 'transit', from: null, to: netS };
    return { verdict: 'unlocalized', from: null, to: null };
  }

  const findings: Finding[] = [];
  let verdict: Verdict = 'ok';
  let severity: Severity = 'ok';
  let cause: Analysis['cause'] = null;
  let segment: Segment | null = null;
  let networks: Analysis['networks'] = null;

  const lossSeg = lossStart >= 0 ? { from: hopNo(lossStart), to: hopNo(endIdx), lossPct: round1(endLoss) } : null;
  const endHop = endIdx >= 0 ? hops[endIdx]! : null;
  const jitterSeg =
    jitterStart >= 0 && endJitter && endHop
      ? {
          from: hopNo(jitterStart),
          to: hopNo(endIdx),
          level: endJitter,
          stdev: endHop.stdev,
          spread: endHop.worst !== null && endHop.avg !== null ? round1(endHop.worst - endHop.avg) : null,
        }
      : null;

  if (lossSeg) {
    const loc = localize(lossStart);
    verdict = loc.verdict;
    networks = loc.from || loc.to ? { from: loc.from, to: loc.to } : null;
    severity = endLoss >= T.lossBad ? 'bad' : 'warn';
    cause = 'loss';
    segment = { from: lossSeg.from, to: lossSeg.to };
    findings.push({
      code: 'persistent_loss',
      severity,
      hops: assessments.filter((a) => a.loss === 'persistent').map((a) => a.n),
      params: { from: lossSeg.from, to: lossSeg.to, lossPct: lossSeg.lossPct },
    });
    if (lossStart === endIdx && targetResponds) {
      findings.push({ code: 'loss_only_at_target', severity: 'info', params: { hop: lossSeg.to } });
    }
  } else if (jitterSeg && jitterSeg.level === 'high') {
    const loc = localize(jitterStart);
    verdict = loc.verdict;
    networks = loc.from || loc.to ? { from: loc.from, to: loc.to } : null;
    severity = 'warn';
    cause = 'jitter';
    segment = { from: jitterSeg.from, to: jitterSeg.to };
  } else if (!targetResponds) {
    verdict = 'target-no-icmp';
    severity = 'warn';
  }

  if (!targetResponds) {
    findings.push({
      code: 'target_no_icmp',
      severity: 'warn',
      params: { target: trace.targetIp ?? trace.target, lastHop: endHop?.n ?? null },
    });
  }

  if (jitterSeg) {
    findings.push({
      code: 'jitter',
      severity: jitterSeg.level === 'high' ? 'warn' : 'info',
      hops: [jitterSeg.from, jitterSeg.to],
      params: {
        level: jitterSeg.level,
        from: jitterSeg.from,
        to: jitterSeg.to,
        stdev: jitterSeg.stdev,
        spread: jitterSeg.spread,
      },
    });
  }

  // Router auffaellig langsam/schwankend -> WLAN/Heimnetz-Hinweis.
  if (homeEnd > 0) {
    const r = hops[homeEnd - 1]!;
    const slow =
      ok[homeEnd - 1] &&
      ((r.avg ?? 0) > T.homeAvg || (r.worst ?? 0) > T.homeWorst || (r.stdev ?? 0) > T.homeStdev);
    if (slow) {
      findings.push({
        code: 'home_latency',
        severity: jitterStart >= 0 && jitterStart < homeEnd ? 'warn' : 'info',
        hops: [r.n],
        params: { hop: r.n, avg: r.avg, worst: r.worst, stdev: r.stdev },
      });
    }
  }

  const rateLimited = assessments.filter((a) => a.loss === 'ratelimit').map((a) => a.n);
  if (rateLimited.length > 0) {
    findings.push({ code: 'ratelimit', severity: 'info', hops: rateLimited, params: { count: rateLimited.length } });
  }
  const silent = assessments.filter((a, i) => a.loss === 'silent' && i < endIdx).map((a) => a.n);
  if (silent.length > 0) {
    findings.push({ code: 'silent_hops', severity: 'info', hops: silent, params: { count: silent.length } });
  }

  if (trace.tcp) {
    const t = trace.tcp;
    if (t.lossPct >= T.lossMin) {
      const sev: Severity = t.lossPct >= T.lossBad ? 'bad' : 'warn';
      findings.push({ code: 'tcp_loss', severity: sev, params: { port: t.port, lossPct: t.lossPct, avg: t.avg } });
      if (verdict === 'target-no-icmp') severity = sev;
    } else {
      findings.push({ code: 'tcp_ok', severity: 'info', params: { port: t.port, lossPct: t.lossPct, avg: t.avg } });
      if (verdict === 'target-no-icmp') severity = 'info';
    }
  }

  const maxSent = Math.max(0, ...hops.map((h) => h.sent ?? 0));
  if (maxSent > 0 && maxSent < T.fewSamples) {
    findings.push({ code: 'few_samples', severity: 'info', params: { sent: maxSent, recommended: 300 } });
  }

  const needsAs =
    verdict === 'unlocalized' ||
    verdict === 'transit' ||
    (verdict === 'handover' && (!networks?.from || !networks?.to));
  if (needsAs && !hops.some((h) => h.asn !== null)) {
    findings.push({ code: 'no_as_info', severity: 'info', params: {} });
  }

  // Hinweise aus den gepflegten Daten (networks.json).
  const db = opts.networks;
  if (db && targetNet?.id) {
    const e = db.entry(targetNet.id);
    if (e) {
      findings.push({
        code: 'target_network',
        severity: 'info',
        params: { network: e.id, name: e.name, type: e.type, asnStatus: e.asnStatus ?? null },
      });
    }
  }
  if (db) {
    const pathIds = new Set(nets.map((n) => n?.id).filter((id): id is string => !!id));
    for (const id of pathIds) {
      for (const issue of db.entry(id)?.issues ?? []) {
        const partner = issue.with?.find((w) => pathIds.has(w)) ?? null;
        if (issue.with?.length && !partner) continue; // betrifft ein Netz, das hier nicht im Pfad ist
        findings.push({
          code: 'known_issue',
          severity: 'info',
          params: { network: id, with: partner, since: issue.since ?? null, until: issue.until ?? null },
          issue,
        });
      }
    }
  }

  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  return {
    verdict,
    severity,
    cause,
    targetResponds,
    endHop: endHop?.n ?? null,
    loss: lossSeg,
    jitter: jitterSeg,
    segment,
    networks,
    isp: ispNet,
    findings,
    hops: assessments,
  };
}
