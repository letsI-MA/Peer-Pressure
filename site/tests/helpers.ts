import { readFileSync } from 'node:fs';
import { newHop, type Hop, type Trace } from '../src/analyzer/model.ts';
import { networkDbFromJson, type NetworkEntry } from '../src/analyzer/networks.ts';

export function fixture(name: string): string {
  return readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
}

export const networksJson = JSON.parse(
  readFileSync(new URL('../../data/networks.json', import.meta.url), 'utf8'),
) as { networks: NetworkEntry[] };
export const networks = networkDbFromJson(networksJson);

/** Kompakter Trace-Builder fuer synthetische Faelle: [ip|host, asn, lossPct, avg, stdev] */
export function mkTrace(rows: Array<[string | null, number | null, number, number?, number?]>): Trace {
  const hops: Hop[] = rows.map(([addr, asn, loss, avg = 10, stdev = 1], i) => {
    const h = newHop(i + 1);
    if (addr === null) {
      h.noReply = true;
      h.lossPct = 100;
      h.sent = 300;
      h.recv = 0;
      return h;
    }
    if (/^[\d.:]+$/.test(addr)) h.ip = addr;
    else h.host = addr;
    h.asn = asn;
    h.sent = 300;
    h.recv = Math.round(300 * (1 - loss / 100));
    h.lossPct = loss;
    h.avg = avg;
    h.best = avg - 1;
    h.worst = avg + 5;
    h.stdev = stdev;
    return h;
  });
  return {
    format: 'peerpressure',
    target: null,
    targetIp: null,
    sourceHost: null,
    startedAt: null,
    meta: {},
    hops,
    tcp: null,
  };
}
