import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { checkCidr, loadData, validateData, type DataSet } from './validate-data.ts';

const fresh = (): DataSet => structuredClone(loadData());
const has = (errors: string[], text: string) => assert.ok(errors.some((e) => e.includes(text)), `erwartet "${text}" in:\n${errors.join('\n')}`);

describe('Datenpruefung', () => {
  test('die echten Daten sind gueltig', () => {
    assert.deepEqual(validateData(loadData()), []);
  });

  test('CIDR-Pruefung', () => {
    assert.equal(checkCidr('80.81.192.0/21'), null);
    assert.equal(checkCidr('2001:7f8::/64'), null);
    assert.match(checkCidr('80.81.192.1/21')!, /Host-Bits/);
    assert.match(checkCidr('10.0.0.0/33')!, /Praefix/);
    assert.match(checkCidr('kein/8')!, /Adresse/);
  });

  test('Schemafehler werden gemeldet', () => {
    const d = fresh();
    d.networks.networks[0].type = 'sonstwas';
    delete d.networks.networks[1].sources;
    d.games.games[0].connections[0].ports = 'viele';
    const e = validateData(d);
    has(e, 'networks.json/networks/0/type');
    has(e, "must have required property 'sources'");
    has(e, 'games.json/games/0/connections/0/ports');
  });

  test('AS-Nummer ohne Status ist ungueltig', () => {
    const d = fresh();
    delete d.networks.networks[0].asnStatus;
    has(validateData(d), 'asnStatus');
  });

  test('doppelte AS-Nummern, Domains und IDs', () => {
    const d = fresh();
    const [a, b] = d.networks.networks;
    b.asn = [...b.asn, a.asn[0]];
    b.rdns = [a.rdns[0]];
    d.networks.networks.push({ ...structuredClone(a), asn: [64512], rdns: [] });
    const e = validateData(d);
    has(e, `AS${a.asn[0]} schon bei "${a.id}"`);
    has(e, `Domain ${a.rdns[0]} schon bei`);
    has(e, 'ID doppelt');
  });

  test('ueberlappende Bereiche verschiedener Netze', () => {
    const d = fresh();
    d.networks.networks[0].ranges = ['104.16.0.0/12'];
    has(validateData(d), 'ueberschneidet');
  });

  test('unbekannte Netz-Verweise und fehlende Quellen bei Spielen', () => {
    const d = fresh();
    d.games.games[0].networks = ['gibt-es-nicht'];
    d.games.games[0].sources = [];
    const e = validateData(d);
    has(e, 'unbekanntes Netz "gibt-es-nicht"');
    has(e, 'ohne Quelle');
  });

  test('Datum in der Zukunft', () => {
    const d = fresh();
    d.networks.networks[0].sources[0].date = '2099-01-01';
    has(validateData(d), 'in der Zukunft');
  });

  test('Problem ohne Quelle wird abgelehnt', () => {
    const d = fresh();
    d.networks.networks[0].issues = [{ id: 'test', summary: { de: 'x' }, sources: [] }];
    has(validateData(d), 'issues/0/sources');
  });
});
