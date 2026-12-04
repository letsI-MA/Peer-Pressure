import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { analyze, type Analysis, type FindingCode } from '../src/analyzer/analyze.ts';
import { parseTrace } from '../src/analyzer/parsers/index.ts';
import { fixture, mkTrace, networks } from './helpers.ts';

const run = (file: string): Analysis => analyze(parseTrace(fixture(file)), { networks });
const codes = (a: Analysis): FindingCode[] => a.findings.map((f) => f.code);
const finding = (a: Analysis, code: FindingCode) => a.findings.find((f) => f.code === code);

describe('Fall: alles ok', () => {
  test('WinMTR ohne Auffaelligkeiten, stummer Hop wird nur erwaehnt', () => {
    const a = run('winmtr-ok.txt');
    assert.equal(a.verdict, 'ok');
    assert.equal(a.severity, 'ok');
    assert.equal(a.loss, null);
    assert.equal(a.segment, null);
    assert.deepEqual(finding(a, 'silent_hops')?.hops, [6]);
    assert.ok(!codes(a).includes('ratelimit'));
    assert.equal(a.isp?.asn, 3320); // ueber rDNS *.t-ipconnect.de
    assert.deepEqual(a.hops.map((h) => h.role), ['home', 'isp', 'isp', 'other', 'other', 'other', 'target']);
  });

  test('mtr --json: ok, aber Hinweis auf zu wenige Messungen', () => {
    const a = run('mtr-json-ok.json');
    assert.equal(a.verdict, 'ok');
    assert.equal(finding(a, 'few_samples')?.params.sent, 10);
  });

  test('pathping (EN): 100 % an Zwischen-Hop ist stumm, CGNAT gehoert zum Provider', () => {
    const a = run('pathping-en-ok.txt');
    assert.equal(a.verdict, 'ok');
    assert.equal(a.hops[1]!.role, 'isp');
    assert.equal(a.hops[2]!.loss, 'silent');
    assert.equal(a.hops[4]!.loss, 'none'); // 1 % liegt unter der Schwelle
  });

  test('eigenes Tool: ok inkl. TCP', () => {
    const a = run('peerpressure-ok.json');
    assert.equal(a.verdict, 'ok');
    assert.ok(codes(a).includes('tcp_ok'));
  });
});

describe('Fall: Rate-Limiting-Falle', () => {
  test('hoher Verlust an Zwischen-Hops, Ziel sauber -> harmlos', () => {
    const a = run('winmtr-ratelimit.txt');
    assert.equal(a.verdict, 'ok');
    assert.equal(a.loss, null);
    assert.deepEqual(finding(a, 'ratelimit')?.hops, [3, 5]);
    assert.equal(a.hops[2]!.loss, 'ratelimit');
    assert.equal(a.hops[4]!.loss, 'ratelimit');
    assert.equal(a.hops[6]!.loss, 'none');
  });

  test('echte Messung (mtr, ICMP): 17 % und 46 % an Zwischen-Hops, Ziel 0 %', () => {
    const a = run('real-mtr-ratelimit.txt');
    assert.equal(a.verdict, 'ok');
    assert.equal(a.loss, null);
    assert.deepEqual(finding(a, 'ratelimit')?.hops, [6, 8]);
    assert.equal(a.isp?.asn, 3320);
    assert.equal(a.hops[0]!.role, 'home');
    assert.equal(a.hops.at(-1)!.role, 'target');
  });

  test('echte Messung (mtr --tcp): Mehrwege-Zeilen und abgeschnittene Werte', () => {
    const t = parseTrace(fixture('real-mtr-tcp-ecmp.txt'));
    assert.equal(t.hops.length, 9); // Zusatzzeilen ohne Hop-Nummer sind keine eigenen Hops
    assert.equal(t.sourceHost, 'pc');
    const h5 = t.hops[4]!;
    assert.equal(h5.ip, '62.115.141.152');
    assert.equal(h5.lossPct, 21);
    assert.equal(h5.avg, 1101); // "1101." (mtr kuerzt breite Werte)
    assert.equal(h5.worst, 7239);
    const a = analyze(t, { networks });
    assert.equal(a.verdict, 'ok');
    assert.deepEqual(finding(a, 'ratelimit')?.hops, [5, 6]);
  });
});

describe('Fall: Heimnetz / WLAN', () => {
  test('Verlust und Jitter ab Hop 1 bis zum Ziel', () => {
    const a = run('mtr-r-wlan.txt');
    assert.equal(a.verdict, 'home');
    assert.equal(a.cause, 'loss');
    assert.equal(a.severity, 'warn'); // 4,5 % < 5 %
    assert.deepEqual(a.loss, { from: 1, to: 7, lossPct: 4.5 });
    assert.equal(a.jitter?.level, 'high');
    assert.equal(a.jitter?.from, 1);
    assert.equal(finding(a, 'home_latency')?.severity, 'warn');
    assert.equal(a.hops[0]!.role, 'home'); // "_gateway" ohne IP
  });
});

describe('Fall: Provider', () => {
  test('Verlust ab dem ersten Provider-Hop', () => {
    const a = run('winmtr-isp.txt');
    assert.equal(a.verdict, 'isp');
    assert.equal(a.severity, 'bad');
    assert.deepEqual(a.segment, { from: 2, to: 6 });
    assert.equal(a.networks?.to?.asn, 3320);
  });
});

describe('Fall: Peering-Problem', () => {
  test('mtr -rwbz: Uebergabe Telekom -> Arelion', () => {
    const a = run('mtr-rwbz-peering.txt');
    assert.equal(a.verdict, 'handover');
    assert.equal(a.severity, 'bad');
    assert.deepEqual(a.loss, { from: 5, to: 9, lossPct: 6 });
    assert.equal(a.networks?.from?.asn, 3320);
    assert.equal(a.networks?.to?.asn, 1299);
    assert.equal(a.networks?.to?.name, 'Arelion (ehem. Telia Carrier)');
    assert.deepEqual(finding(a, 'persistent_loss')?.hops, [5, 6, 8, 9]);
    assert.equal(a.hops[6]!.loss, 'silent');
    assert.ok(!codes(a).includes('no_as_info'));
  });

  test('pathping (DE) ohne AS-Spalte: Netze ueber rDNS erkannt', () => {
    const a = run('pathping-de-peering.txt');
    assert.equal(a.verdict, 'handover');
    assert.deepEqual(a.segment, { from: 4, to: 7 });
    assert.equal(a.networks?.from?.asn, 3320);
    assert.equal(a.networks?.to?.asn, 1299);
  });
});

describe('Fall: Ziel ohne ICMP', () => {
  test('mtr --json: Ziel antwortet nicht, Weg davor sauber', () => {
    const a = run('mtr-json-no-icmp.json');
    assert.equal(a.verdict, 'target-no-icmp');
    assert.equal(a.severity, 'warn');
    assert.equal(a.targetResponds, false);
    assert.equal(a.endHop, 5);
    assert.ok(codes(a).includes('target_no_icmp'));
    assert.ok(!codes(a).includes('silent_hops')); // stumme Hops am Ende sind das Ziel-Thema
  });

  test('eigenes Tool: TCP-Messung zeigt, dass die Verbindung ok ist', () => {
    const a = run('peerpressure-no-icmp-tcp.json');
    assert.equal(a.verdict, 'target-no-icmp');
    assert.equal(a.severity, 'info');
    assert.equal(finding(a, 'tcp_ok')?.params.port, 27015);
  });

  test('TCP-Verlust macht es zum echten Problem', () => {
    const t = parseTrace(fixture('peerpressure-no-icmp-tcp.json'));
    t.tcp = { ...t.tcp!, ok: 54, lossPct: 10 };
    const a = analyze(t, { networks });
    assert.equal(a.severity, 'bad');
    assert.ok(codes(a).includes('tcp_loss'));
  });
});

describe('Lokalisierung (synthetisch)', () => {
  test('Verlust innerhalb eines Transit-Netzes', () => {
    const a = analyze(
      mkTrace([
        ['192.168.0.1', null, 0],
        ['62.155.243.55', 3320, 0],
        ['62.115.114.88', 1299, 0],
        ['62.115.120.7', 1299, 8],
        ['62.115.120.9', 1299, 8],
        ['88.198.10.20', 24940, 8],
      ]),
      { networks },
    );
    // Start an Hop 4 (AS1299), Vorgaenger ebenfalls AS1299 -> Transit
    assert.equal(a.verdict, 'transit');
    assert.equal(a.networks?.to?.asn, 1299);
  });

  test('Verlust erst im Zielnetz', () => {
    const a = analyze(
      mkTrace([
        ['192.168.0.1', null, 0],
        ['62.155.243.55', 3320, 0],
        ['62.115.114.88', 1299, 0],
        ['213.239.229.21', 24940, 0],
        ['213.239.229.30', 24940, 7],
        ['88.198.10.20', 24940, 7],
      ]),
      { networks },
    );
    assert.equal(a.verdict, 'target-network');
    assert.equal(a.networks?.to?.asn, 24940);
  });

  test('ohne Netz-Infos: nicht genauer lokalisierbar + Hinweis auf AS-Lookup', () => {
    const a = analyze(
      mkTrace([
        ['192.168.0.1', null, 0],
        ['198.51.100.1', null, 0],
        ['198.51.100.9', null, 0],
        ['203.0.113.5', null, 6],
        ['203.0.113.77', null, 6],
      ]),
    );
    // Hop 3 ist nicht als Provider erkennbar -> Uebergabe/weiterer Weg unklar
    assert.equal(a.verdict, 'unlocalized');
    assert.ok(codes(a).includes('no_as_info'));
  });

  test('Verlust nur am Ziel selbst', () => {
    const a = analyze(
      mkTrace([
        ['192.168.0.1', null, 0],
        ['62.155.243.55', 3320, 0],
        ['88.198.10.20', 24940, 4],
      ]),
      { networks },
    );
    assert.equal(a.verdict, 'handover');
    assert.ok(codes(a).includes('loss_only_at_target'));
  });

  test('Kette toleriert schwankende Werte, bricht aber bei 0 %', () => {
    const a = analyze(
      mkTrace([
        ['192.168.0.1', null, 0],
        ['62.155.243.55', 3320, 3],   // Rate-Limiting (danach 0 %)
        ['217.5.95.2', 3320, 0],
        ['62.115.114.88', 1299, 12],  // Start der Kette
        [null, null, 100],            // stummer Hop unterbricht nicht
        ['62.115.120.7', 1299, 5],    // >= 50 % von 8 %
        ['88.198.10.20', 24940, 8],
      ]),
      { networks },
    );
    assert.deepEqual(a.loss, { from: 4, to: 7, lossPct: 8 });
    assert.equal(a.hops[1]!.loss, 'ratelimit');
    assert.equal(a.hops[4]!.loss, 'silent');
    assert.equal(a.verdict, 'handover');
  });

  test('hoher Jitter ohne Verlust wird lokalisiert', () => {
    const a = analyze(
      mkTrace([
        ['192.168.0.1', null, 0, 1, 0.3],
        ['62.155.243.55', 3320, 0, 9, 1],
        ['62.115.114.88', 1299, 0, 30, 22],
        ['88.198.10.20', 24940, 0, 38, 25],
      ]),
      { networks },
    );
    assert.equal(a.cause, 'jitter');
    assert.equal(a.verdict, 'handover');
    assert.equal(a.severity, 'warn');
    assert.deepEqual(a.segment, { from: 3, to: 4 });
  });
});
