import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { analyze } from '../src/analyzer/analyze.ts';
import { inCidr, ipToBigInt } from '../src/analyzer/ip.ts';
import {
  createRipeStatLookup,
  enrichTrace,
  lookupCandidates,
  parseRipeStatPrefixOverview,
  type IpLookup,
} from '../src/analyzer/lookup.ts';
import { createNetworkDb, type NetworkEntry } from '../src/analyzer/networks.ts';
import { parseTrace, parseTraces } from '../src/analyzer/parsers/index.ts';
import { fixture, mkTrace, networks, networksJson } from './helpers.ts';

describe('IP-Ranges', () => {
  test('IPv4 und IPv6 in CIDR', () => {
    assert.ok(inCidr('80.239.145.96', '80.239.128.0/18'));
    assert.ok(!inCidr('80.239.192.1', '80.239.128.0/18'));
    assert.ok(inCidr('2a01:4f8:1:2::3', '2a01:4f8::/32'));
    assert.ok(!inCidr('2a01:4f9::1', '2a01:4f8::/32'));
    assert.ok(!inCidr('80.239.145.96', '2a01:4f8::/32'));
    assert.ok(inCidr('10.1.2.3', '10.1.2.3'));
    assert.equal(ipToBigInt('::1')?.value, 1n);
    assert.equal(ipToBigInt('1::2::3'), null);
  });
});

describe('networks.json', () => {
  test('IDs eindeutig, AS-Nummern nicht doppelt, Quellen mit Datum', () => {
    const ids = networksJson.networks.map((n) => n.id);
    assert.equal(new Set(ids).size, ids.length);
    const asns = networksJson.networks.flatMap((n) => n.asn ?? []);
    assert.equal(new Set(asns).size, asns.length);
    for (const n of networksJson.networks) {
      for (const s of n.sources ?? []) assert.match(s.date, /^\d{4}-\d{2}-\d{2}$/, n.id);
    }
  });

  test('Reihenfolge: AS aus dem Log vor rDNS vor IP-Range', () => {
    const db = createNetworkDb([
      { id: 'a', name: 'Netz A', type: 'isp', asn: [64500], rdns: ['a.example'], ranges: ['198.51.100.0/24'] },
      { id: 'b', name: 'Netz B', type: 'carrier', asn: [64501], ranges: ['203.0.113.0/24'] },
    ]);
    assert.equal(db.resolve({ asn: 64501, host: 'x.a.example', ip: '198.51.100.1' })?.id, 'b');
    assert.equal(db.resolve({ asn: null, host: 'x.a.example', ip: '203.0.113.1' })?.via, 'rdns');
    assert.equal(db.resolve({ asn: null, host: null, ip: '203.0.113.1' })?.id, 'b');
    assert.equal(db.resolve({ asn: null, host: null, ip: '192.0.2.1' }), null);
    // Unbekanntes AS: Name aus dem Log/Lookup
    const unknown = db.resolve({ asn: 64999, host: null, ip: null, asName: 'EXAMPLE-AS', asnSource: 'lookup' });
    assert.deepEqual(unknown, { key: 'AS64999', id: null, asn: 64999, name: 'EXAMPLE-AS', type: null, via: 'lookup' });
  });
});

describe('Hinweise aus den Daten', () => {
  const entries: NetworkEntry[] = [
    { id: 'prov', name: 'Provider X', type: 'isp', asn: [64500] },
    {
      id: 'carrier',
      name: 'Carrier Y',
      type: 'carrier',
      asn: [64501],
      issues: [
        {
          id: 'prov-carrier-abends',
          summary: { de: 'Abends Engpass zwischen Provider X und Carrier Y.' },
          with: ['prov'],
          since: '2026-01',
          sources: [{ url: 'https://example.org/quelle', date: '2026-11-01' }],
        },
        {
          id: 'nur-mit-anderem',
          summary: { de: 'Betrifft nur Provider Z.' },
          with: ['provider-z'],
          sources: [{ url: 'https://example.org/z', date: '2026-11-01' }],
        },
      ],
    },
    { id: 'game', name: 'Game Net', type: 'game', asn: [64502], asnStatus: 'unverified' },
  ];
  const db = createNetworkDb(entries);
  const trace = mkTrace([
    ['192.168.0.1', null, 0],
    ['198.51.100.1', 64500, 0],
    ['203.0.113.1', 64501, 6],
    ['192.0.2.10', 64502, 6],
  ]);

  test('bekanntes Problem zwischen zwei Netzen im Pfad wird mit Quelle angezeigt', () => {
    const a = analyze(trace, { networks: db });
    assert.equal(a.verdict, 'handover');
    const issues = a.findings.filter((f) => f.code === 'known_issue');
    assert.equal(issues.length, 1);
    assert.equal(issues[0]!.issue?.id, 'prov-carrier-abends');
    assert.equal(issues[0]!.params.with, 'prov');
    assert.equal(issues[0]!.issue?.sources[0]?.url, 'https://example.org/quelle');
  });

  test('Zielnetz aus den Daten wird benannt, inkl. Verifizierungsstatus', () => {
    const a = analyze(trace, { networks: db });
    const t = a.findings.find((f) => f.code === 'target_network');
    assert.deepEqual(t?.params, { network: 'game', name: 'Game Net', type: 'game', asnStatus: 'unverified' });
  });
});

describe('Online-Lookup (Opt-in)', () => {
  const ripeResponse = {
    status: 'ok',
    data: { asns: [{ asn: 64496, holder: 'EXAMPLE-NET' }], resource: '192.0.2.0/24' },
  };

  test('Antwort von RIPEstat wird ausgewertet', () => {
    assert.deepEqual(parseRipeStatPrefixOverview(ripeResponse), { asn: 64496, holder: 'EXAMPLE-NET', prefix: '192.0.2.0/24' });
    assert.deepEqual(parseRipeStatPrefixOverview({ data: { asns: [], resource: 'x' } }), { asn: null, holder: null, prefix: 'x' });
    assert.equal(parseRipeStatPrefixOverview({}), null);
  });

  test('nur oeffentliche, unbekannte IPs; nie private, CGNAT, eigene IP oder maskierte Hops', () => {
    const t = parseTrace(fixture('pathping-en-ok.txt'));
    t.hops[5]!.redacted = 'isp';
    const ips = lookupCandidates(t, networks, { exclude: ['62.115.114.88'] });
    // 192.168.1.1 privat, 100.72.0.1 CGNAT, 62.115.114.88 ausgeschlossen, 213.239.229.21 maskiert
    assert.deepEqual(ips, ['62.155.243.55', '217.5.95.2', '88.198.10.20']);
  });

  test('Hops mit AS im Log oder lokal bekanntem Netz werden nicht abgefragt', () => {
    assert.deepEqual(lookupCandidates(parseTrace(fixture('mtr-rwbz-peering.txt')), networks), []);
    assert.deepEqual(lookupCandidates(parseTrace(fixture('pathping-de-peering.txt')), networks), []);
  });

  test('enrichTrace ergaenzt AS-Infos, Original bleibt unveraendert', async () => {
    const asked: string[] = [];
    const lookup: IpLookup = async (ip) => {
      asked.push(ip);
      if (ip === '62.155.243.55' || ip === '217.5.95.2') return { asn: 3320, holder: 'DTAG', prefix: null };
      if (ip === '88.198.10.20') return { asn: 24940, holder: 'HETZNER-AS', prefix: null };
      return null;
    };
    const orig = parseTrace(fixture('pathping-en-ok.txt'));
    const res = await enrichTrace(orig, networks, lookup, { concurrency: 2 });
    assert.deepEqual([...asked].sort(), ['213.239.229.21', '217.5.95.2', '62.115.114.88', '62.155.243.55', '88.198.10.20']);
    assert.deepEqual(res.failed.sort(), ['213.239.229.21', '62.115.114.88']);
    assert.equal(res.trace.hops[3]!.asn, 3320);
    assert.equal(res.trace.hops[3]!.asnSource, 'lookup');
    assert.equal(orig.hops[3]!.asn, null);
    const a = analyze(res.trace, { networks });
    assert.equal(a.isp?.id, 'telekom');
    assert.equal(a.hops[6]!.net?.via, 'lookup');
  });

  test('RIPEstat-Lookup: Cache, korrekte URL, keine privaten Abfragen', async () => {
    const urls: string[] = [];
    const fakeFetch = (async (url: string | URL | Request) => {
      urls.push(String(url));
      return new Response(JSON.stringify(ripeResponse), { status: 200 });
    }) as typeof fetch;
    const lookup = createRipeStatLookup({ fetch: fakeFetch });
    assert.equal(await lookup('192.168.1.1'), null);
    assert.equal(await lookup('100.64.1.1'), null);
    const r1 = await lookup('192.0.2.1');
    const r2 = await lookup('192.0.2.1');
    assert.equal(r1?.asn, 64496);
    assert.equal(r2, r1);
    assert.deepEqual(urls, ['https://stat.ripe.net/data/prefix-overview/data.json?resource=192.0.2.1&sourceapp=peerpressure']);
  });

  test('Netzwerkfehler fuehren zu null statt Absturz', async () => {
    const lookup = createRipeStatLookup({ fetch: (async () => { throw new Error('offline'); }) as typeof fetch });
    assert.equal(await lookup('192.0.2.1'), null);
  });
});

describe('Sammeldatei (mehrere Ziele)', () => {
  test('parseTraces liefert alle Ziele inkl. Rolle und AS-Namen', () => {
    const traces = parseTraces(fixture('peerpressure-batch.json'));
    assert.equal(traces.length, 2);
    assert.equal(traces[0]!.meta.targetRole, 'game');
    assert.equal(traces[1]!.meta.targetRole, 'reference');
    assert.equal(traces[0]!.hops[1]!.asName, 'DTAG Deutsche Telekom AG');
    assert.equal(traces[0]!.hops[1]!.asnSource, 'log');
  });

  test('Spielziel mit Verlust, Vergleichsziel sauber', () => {
    const [game, ref] = parseTraces(fixture('peerpressure-batch.json')).map((t) => analyze(t, { networks }));
    assert.equal(game!.verdict, 'handover');
    assert.equal(game!.networks?.to?.id, 'arelion');
    assert.equal(ref!.verdict, 'ok');
    assert.equal(ref!.findings.find((f) => f.code === 'target_network')?.params.network, 'cloudflare');
  });

  test('parseTrace auf Sammeldatei liefert den ersten Trace', () => {
    assert.equal(parseTrace(fixture('peerpressure-batch.json')).targetIp, '88.198.10.20');
  });
});
