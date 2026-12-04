/**
 * Anonymisierung, damit ein Ergebnis gefahrlos in Foren gepostet werden kann.
 *
 * Entfernt bzw. maskiert:
 *  - private / CGNAT / Link-Local-Adressen und deren Hostnamen (Heimnetz)
 *  - die eigene oeffentliche IP (falls angegeben) – ueberall, auch in Hostnamen
 *  - Hostnamen der ersten oeffentlichen Hops (Provider-Zugang, verraten oft
 *    Anschluss, Ort oder kodierte Kunden-IP); deren IPs werden auf /24 maskiert
 *  - den Namen des messenden Rechners
 *
 * Bleibt erhalten: Backbone-Hops, Ziel, AS-Nummern und alle Messwerte.
 */
import { classifyIp, isIPv4, maskIp } from './ip.ts';
import type { Trace } from './model.ts';

export interface AnonymizeOptions {
  /** Eigene oeffentliche IP, falls bekannt (wird ueberall entfernt). */
  publicIp?: string | null;
  /** Wie viele oeffentliche Hops nach dem Heimnetz maskiert werden. Standard: 2 */
  ispHops?: number;
}

/** Hex-Schreibweise einer IPv4 (z. B. Telekom-Hostnamen "p3e9bf337..."). */
function ipv4Hex(ip: string): string | null {
  if (!isIPv4(ip)) return null;
  return ip
    .split('.')
    .map((p) => Number(p).toString(16).padStart(2, '0'))
    .join('');
}

function containsIp(host: string, ip: string): boolean {
  const h = host.toLowerCase();
  if (h.includes(ip)) return true;
  if (isIPv4(ip)) {
    const dashed = ip.replace(/\./g, '-');
    const reversed = ip.split('.').reverse().join('-');
    const hex = ipv4Hex(ip);
    return h.includes(dashed) || h.includes(reversed) || (hex !== null && h.includes(hex));
  }
  return false;
}

export function anonymize(trace: Trace, opts: AnonymizeOptions = {}): Trace {
  const ispHops = opts.ispHops ?? 2;
  const publicIp = opts.publicIp?.trim() || null;
  let masked = 0;
  let pastHome = false;

  const hops = trace.hops.map((orig) => {
    const h = { ...orig };
    const cls = classifyIp(h.ip);
    const localByName = h.ip === null && h.host !== null && !pastHome && !h.host.includes('.');

    if (publicIp && (h.ip === publicIp || (h.host && containsIp(h.host, publicIp)))) {
      h.ip = null;
      h.host = null;
      h.redacted = 'self';
      pastHome = true;
      return h;
    }
    if (cls === 'private' || cls === 'loopback' || cls === 'linklocal' || cls === 'cgnat' || localByName) {
      h.ip = null;
      h.host = null;
      h.redacted = 'private';
      return h;
    }
    if (!pastHome && h.ip === null && h.host !== null && /\.(box|lan|local|home|internal|ip)$/i.test(h.host)) {
      // Router nur per Name bekannt (z. B. "fritz.box") -> Heimnetz
      h.host = null;
      h.redacted = 'private';
      return h;
    }
    if (h.noReply) return h;
    pastHome = true;
    if (masked < ispHops) {
      masked++;
      h.host = null;
      h.ip = h.ip ? maskIp(h.ip) : null;
      h.redacted = 'isp';
    }
    return h;
  });

  const meta = { ...trace.meta };
  delete meta.sourceIp;
  meta.anonymized = true;

  return {
    ...trace,
    sourceHost: null,
    meta,
    hops,
    tcp: trace.tcp ? { ...trace.tcp } : null,
  };
}
