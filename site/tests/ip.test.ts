import assert from 'node:assert/strict';
import { test } from 'node:test';
import { classifyIp, isIp, maskIp } from '../src/analyzer/ip.ts';
import { parseHostField } from '../src/analyzer/util.ts';

test('classifyIp erkennt Adressbereiche', () => {
  assert.equal(classifyIp('192.168.178.1'), 'private');
  assert.equal(classifyIp('10.0.0.1'), 'private');
  assert.equal(classifyIp('172.16.5.4'), 'private');
  assert.equal(classifyIp('172.32.0.1'), 'public');
  assert.equal(classifyIp('100.72.0.1'), 'cgnat');
  assert.equal(classifyIp('169.254.1.1'), 'linklocal');
  assert.equal(classifyIp('62.155.243.55'), 'public');
  assert.equal(classifyIp('fe80::1'), 'linklocal');
  assert.equal(classifyIp('fd00::1'), 'private');
  assert.equal(classifyIp('2003:e2::1'), 'public');
  assert.equal(classifyIp('256.1.1.1'), 'invalid');
  assert.equal(classifyIp(null), 'invalid');
});

test('isIp / maskIp', () => {
  assert.ok(isIp('8.8.8.8'));
  assert.ok(isIp('2001:db8::1'));
  assert.ok(!isIp('fritz.box'));
  assert.equal(maskIp('62.155.243.55'), '62.155.243.x');
  assert.equal(maskIp('2003:e2:1234:5678::1'), '2003:e2:1234::x');
});

test('parseHostField zerlegt Host-Angaben', () => {
  assert.deepEqual(parseHostField('fritz.box (192.168.178.1)'), { host: 'fritz.box', ip: '192.168.178.1', noReply: false });
  assert.deepEqual(parseHostField('fritz.box [192.168.178.1]'), { host: 'fritz.box', ip: '192.168.178.1', noReply: false });
  assert.deepEqual(parseHostField('8.8.8.8'), { host: null, ip: '8.8.8.8', noReply: false });
  assert.deepEqual(parseHostField('dns.google'), { host: 'dns.google', ip: null, noReply: false });
  assert.equal(parseHostField('???').noReply, true);
  assert.equal(parseHostField('No response from host').noReply, true);
  assert.equal(parseHostField('Request timed out.').noReply, true);
});
