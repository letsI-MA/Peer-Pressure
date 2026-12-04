import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ParseError } from '../src/analyzer/model.ts';
import { detectFormat, parseTrace } from '../src/analyzer/parsers/index.ts';
import { fixture } from './helpers.ts';

describe('Formaterkennung', () => {
  const cases: Array<[string, string]> = [
    ['winmtr-ok.txt', 'winmtr'],
    ['winmtr-ratelimit.txt', 'winmtr'],
    ['mtr-rwbz-peering.txt', 'mtr-report'],
    ['mtr-r-wlan.txt', 'mtr-report'],
    ['real-mtr-ratelimit.txt', 'mtr-report'],
    ['real-mtr-tcp-ecmp.txt', 'mtr-report'],
    ['mtr-json-ok.json', 'mtr-json'],
    ['mtr-json-no-icmp.json', 'mtr-json'],
    ['pathping-de-peering.txt', 'pathping'],
    ['pathping-en-ok.txt', 'pathping'],
    ['peerpressure-ok.json', 'peerpressure'],
  ];
  for (const [file, format] of cases) {
    test(`${file} -> ${format}`, () => assert.equal(detectFormat(fixture(file)), format));
  }

  test('leere Eingabe und Unbekanntes werfen ParseError', () => {
    assert.throws(() => parseTrace('   '), (e) => e instanceof ParseError && e.code === 'empty');
    assert.throws(() => parseTrace('hallo welt'), (e) => e instanceof ParseError && e.code === 'unknown_format');
    assert.throws(() => parseTrace('{"foo": 1}'), (e) => e instanceof ParseError && e.code === 'unknown_format');
  });

  test('BOM und Windows-Zeilenenden werden toleriert', () => {
    const t = parseTrace('﻿' + fixture('winmtr-ok.txt').replace(/\n/g, '\r\n'));
    assert.equal(t.hops.length, 7);
  });
});

describe('WinMTR', () => {
  test('liest alle Hops inkl. "No response from host"', () => {
    const t = parseTrace(fixture('winmtr-ok.txt'));
    assert.equal(t.format, 'winmtr');
    assert.equal(t.hops.length, 7);
    assert.deepEqual(
      { host: t.hops[0]!.host, ip: t.hops[0]!.ip, sent: t.hops[0]!.sent, avg: t.hops[0]!.avg },
      { host: 'fritz.box', ip: null, sent: 300, avg: 1 },
    );
    const silent = t.hops[5]!;
    assert.equal(silent.noReply, true);
    assert.equal(silent.lossPct, 100);
    assert.equal(silent.avg, null);
    assert.equal(t.target, '80.239.145.96');
    assert.equal(t.targetIp, '80.239.145.96');
    assert.equal(t.meta.toolVersion, '0.92');
  });

  test('Verlust wird genau aus Sent/Recv berechnet', () => {
    const t = parseTrace(fixture('winmtr-ratelimit.txt'));
    assert.equal(t.hops[2]!.lossPct, 38);
    assert.equal(t.hops[4]!.lossPct, 14);
  });
});

describe('mtr report', () => {
  test('-rwbz: AS-Spalte, Hostname + IP, Zusatzzeilen ignoriert', () => {
    const t = parseTrace(fixture('mtr-rwbz-peering.txt'));
    assert.equal(t.hops.length, 9);
    assert.equal(t.sourceHost, 'archlinux');
    assert.equal(t.startedAt, '2026-11-28T20:15:03+0100');
    const h5 = t.hops[4]!;
    assert.deepEqual(
      { n: h5.n, asn: h5.asn, host: h5.host, ip: h5.ip, loss: h5.lossPct, sent: h5.sent, avg: h5.avg, stdev: h5.stdev },
      { n: 5, asn: 1299, host: 'ffm-bb2-link.ip.twelve99.net', ip: '62.115.114.88', loss: 7.3, sent: 300, avg: 12.9, stdev: 4.2 },
    );
    assert.equal(t.hops[0]!.asn, null); // AS???
    assert.equal(t.hops[3]!.ip, '80.156.161.186');
    assert.equal(t.hops[3]!.host, null);
    assert.equal(t.hops[6]!.noReply, true);
    assert.equal(t.hops[6]!.avg, null);
    assert.equal(t.targetIp, '88.198.10.20');
  });

  test('-r: klassisches "|--"-Format', () => {
    const t = parseTrace(fixture('mtr-r-wlan.txt'));
    assert.equal(t.hops.length, 7);
    assert.equal(t.hops[0]!.host, '_gateway');
    assert.equal(t.hops[0]!.lossPct, 4.5);
    assert.equal(t.hops[0]!.recv, 191);
    assert.equal(t.hops[0]!.worst, 187.3);
    assert.equal(t.hops[5]!.noReply, true);
  });

  test('Spalten folgen der HOST-Zeile (--order)', () => {
    const text = [
      'HOST: box    Snt   Loss%   Avg',
      '  1.|-- 10.0.0.1     50    2.0%   1.5',
    ].join('\n');
    const t = parseTrace(text);
    assert.equal(t.hops[0]!.sent, 50);
    assert.equal(t.hops[0]!.lossPct, 2);
    assert.equal(t.hops[0]!.avg, 1.5);
  });
});

describe('mtr --json', () => {
  test('liest Hubs, ASN und Ziel', () => {
    const t = parseTrace(fixture('mtr-json-ok.json'));
    assert.equal(t.format, 'mtr-json');
    assert.equal(t.hops.length, 6);
    assert.equal(t.target, 'dns.google');
    assert.equal(t.targetIp, '8.8.8.8');
    assert.equal(t.sourceHost, 'archlinux');
    assert.equal(t.hops[1]!.asn, 3320);
    assert.equal(t.hops[0]!.asn, null);
    assert.equal(t.hops[4]!.noReply, true);
    assert.equal(t.meta.cycles, 10);
  });

  test('"count" als String (aeltere mtr-Versionen)', () => {
    const t = parseTrace(fixture('mtr-json-no-icmp.json'));
    assert.deepEqual(t.hops.map((h) => h.n), [1, 2, 3, 4, 5, 6, 7]);
    assert.equal(t.target, '88.198.10.21');
    assert.equal(t.targetIp, null);
  });
});

describe('pathping', () => {
  test('deutsche Ausgabe', () => {
    const t = parseTrace(fixture('pathping-de-peering.txt'));
    assert.equal(t.format, 'pathping');
    assert.equal(t.hops.length, 7);
    assert.equal(t.target, 'static.88-198-10-20.clients.your-server.de');
    assert.equal(t.targetIp, '88.198.10.20');
    assert.equal(t.sourceHost, 'DESKTOP-4K2L9QF.fritz.box');
    const h5 = t.hops[4]!;
    assert.deepEqual(
      { n: h5.n, loss: h5.lossPct, sent: h5.sent, recv: h5.recv, avg: h5.avg, host: h5.host, ip: h5.ip },
      { n: 5, loss: 9, sent: 100, recv: 91, avg: 13, host: 'ffm-bb2-link.ip.twelve99.net', ip: '62.115.114.88' },
    );
  });

  test('englische Ausgabe mit -n und "---"', () => {
    const t = parseTrace(fixture('pathping-en-ok.txt'));
    assert.equal(t.hops.length, 7);
    assert.equal(t.target, '88.198.10.20');
    assert.equal(t.sourceHost, '192.168.1.23');
    assert.equal(t.hops[2]!.lossPct, 100);
    assert.equal(t.hops[2]!.recv, 0);
    assert.equal(t.hops[2]!.avg, null);
  });
});

describe('PeerPressure-JSON', () => {
  test('liest Hops, Meta und TCP-Messung', () => {
    const t = parseTrace(fixture('peerpressure-ok.json'));
    assert.equal(t.format, 'peerpressure');
    assert.equal(t.hops.length, 6);
    assert.equal(t.targetIp, '80.239.145.96');
    assert.equal(t.meta.gameId, 'ffxiv');
    assert.equal(t.meta.targetPort, 55021);
    assert.equal(t.hops[1]!.asn, 3320);
    assert.equal(t.hops[4]!.noReply, true);
    assert.equal(t.tcp?.ok, 60);
    assert.equal(t.tcp?.avg, 18.4);
  });

  test('anonymisierte Hops (redacted) zaehlen nicht als stumm', () => {
    const hop = (n: number, ip: string | null, redacted?: string) => ({ hop: n, ip, host: null, asn: null, sent: 10, recv: 10, lossPct: 0, last: 1, best: 1, avg: 1, worst: 2, stdev: 0.1, ...(redacted ? { redacted } : {}) });
    const json = JSON.stringify({ format: 'peerpressure-trace', version: 1, anonymized: true, target: { ip: '1.1.1.1' },
      hops: [hop(1, null, 'private'), hop(2, '62.155.245.x', 'isp'), hop(3, '1.1.1.1')] });
    const t = parseTrace(json);
    assert.equal(t.hops[0]!.redacted, 'private');
    assert.equal(t.hops[0]!.noReply, false);
    assert.equal(t.hops[0]!.avg, 1);
    assert.equal(t.hops[1]!.redacted, 'isp');
    assert.equal(t.hops[2]!.redacted, undefined);
  });

  test('falsche Version wird abgelehnt', () => {
    const json = JSON.stringify({ format: 'peerpressure-trace', version: 99, hops: [] });
    assert.throws(() => parseTrace(json), (e) => e instanceof ParseError && e.code === 'invalid');
  });
});
