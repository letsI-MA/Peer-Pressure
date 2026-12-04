import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { anonymize } from '../src/analyzer/anonymize.ts';
import { formatMarkdown, formatText } from '../src/analyzer/format.ts';
import { parseTrace } from '../src/analyzer/parsers/index.ts';
import { fixture } from './helpers.ts';

describe('anonymize', () => {
  test('pathping: Rechnername, Heimnetz und erste Provider-Hops entfernt', () => {
    const t = anonymize(parseTrace(fixture('pathping-de-peering.txt')));
    assert.equal(t.sourceHost, null);
    assert.equal(t.meta.sourceIp, undefined);
    assert.equal(t.meta.anonymized, true);
    assert.deepEqual(
      t.hops.slice(0, 4).map((h) => [h.redacted ?? null, h.host, h.ip]),
      [
        ['private', null, null],
        ['isp', null, '62.155.243.x'],
        ['isp', null, '217.5.95.x'],
        [null, 'ffm-b11-link.ip.twelve99.net', '62.115.47.160'],
      ],
    );
    // Ziel und Messwerte bleiben erhalten
    assert.equal(t.target, 'static.88-198-10-20.clients.your-server.de');
    assert.equal(t.hops[6]!.lossPct, 8);
  });

  test('WinMTR: Router nur per Name ("fritz.box") wird als Heimnetz erkannt', () => {
    const t = anonymize(parseTrace(fixture('winmtr-ok.txt')));
    assert.equal(t.hops[0]!.redacted, 'private');
    assert.equal(t.hops[1]!.redacted, 'isp');
    assert.equal(t.hops[1]!.host, null);
  });

  test('CGNAT-Adressen werden entfernt, Anzahl maskierter Hops einstellbar', () => {
    const t = anonymize(parseTrace(fixture('pathping-en-ok.txt')), { ispHops: 1 });
    assert.equal(t.hops[1]!.redacted, 'private'); // 100.72.0.1
    assert.equal(t.hops[2]!.ip, '62.155.243.x');
    assert.equal(t.hops[3]!.ip, '217.5.95.2');
  });

  test('eigene oeffentliche IP wird auch in Hostnamen gefunden', () => {
    const text = [
      'HOST: pc    Loss%   Snt   Last   Avg  Best  Wrst StDev',
      '  1.|-- 192.168.1.1                         0.0%    10    1.0   1.0   1.0   1.0   0.0',
      '  2.|-- p5b2a1c3d.dip0.t-ipconnect.de       0.0%    10    8.0   8.0   8.0   8.0   0.0',
      '  3.|-- 217.5.95.2                          0.0%    10    9.0   9.0   9.0   9.0   0.0',
    ].join('\n');
    // 0x5b2a1c3d = 91.42.28.61
    const t = anonymize(parseTrace(text), { publicIp: '91.42.28.61', ispHops: 0 });
    assert.equal(t.hops[1]!.redacted, 'self');
    assert.equal(t.hops[1]!.host, null);
    assert.equal(t.hops[2]!.ip, '217.5.95.2');
  });

  test('Original bleibt unveraendert', () => {
    const orig = parseTrace(fixture('pathping-de-peering.txt'));
    anonymize(orig);
    assert.equal(orig.hops[0]!.ip, '192.168.178.1');
    assert.equal(orig.sourceHost, 'DESKTOP-4K2L9QF.fritz.box');
  });
});

describe('format', () => {
  test('Text-Export enthaelt nach Anonymisierung keine privaten Daten', () => {
    const t = anonymize(parseTrace(fixture('mtr-rwbz-peering.txt')));
    const out = formatText(t, { summary: ['Verlust ab Hop 5'], footer: 'PeerPressure' });
    for (const secret of ['192.168.', 'fritz.box', 'archlinux', 't-ipconnect', '62.155.243.55']) {
      assert.ok(!out.includes(secret), `enthaelt ${secret}`);
    }
    assert.match(out, /\[Provider\] 62\.155\.243\.x/);
    assert.match(out, /AS1299/);
    assert.match(out, /StDev/);
    assert.match(out, /anonymisiert/);
    assert.match(out, /Verlust ab Hop 5/);
  });

  test('Text-Export ist spaltenbuendig', () => {
    const out = formatText(parseTrace(fixture('winmtr-ok.txt')));
    const rows = out.split('\n').filter((l) => /^\s*\d+\s/.test(l));
    assert.equal(rows.length, 7);
    const lossCol = rows.map((r) => r.indexOf('%'));
    assert.ok(lossCol.every((c) => c === lossCol[0]), 'Verlust-Spalte nicht buendig');
  });

  test('Markdown-Tabelle mit escapten Sonderzeichen', () => {
    const md = formatMarkdown(anonymize(parseTrace(fixture('winmtr-ok.txt'))));
    const lines = md.split('\n');
    assert.ok(lines.some((l) => l.startsWith('| Hop | Host |')));
    assert.ok(lines.some((l) => l.startsWith('|---:|:---|')));
    assert.ok(md.includes('\\[Heimnetz\\]'));
    assert.ok(!md.includes('fritz.box'));
  });

  test('pathping ohne Best/Worst: Spalten werden weggelassen', () => {
    const out = formatText(parseTrace(fixture('pathping-de-peering.txt')));
    assert.ok(!out.includes('Worst'));
    assert.ok(out.includes('Avg'));
  });
});
