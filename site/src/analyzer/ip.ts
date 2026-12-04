/**
 * Kleine IP-Hilfsfunktionen (IPv4 + IPv6), ohne Abhaengigkeiten.
 */

export type IpClass = 'public' | 'private' | 'cgnat' | 'loopback' | 'linklocal' | 'invalid';

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function parseIPv4(s: string): [number, number, number, number] | null {
  const m = V4.exec(s);
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])] as const;
  if (parts.some((p) => p > 255)) return null;
  return [parts[0], parts[1], parts[2], parts[3]];
}

export function isIPv4(s: string): boolean {
  return parseIPv4(s) !== null;
}

export function isIPv6(s: string): boolean {
  // Bewusst grob: enthaelt ':' und nur Hex-Ziffern, ':' und '.' (fuer ::ffff:1.2.3.4).
  if (!s.includes(':') || s.length < 2 || s.length > 45) return false;
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return false;
  return (s.match(/::/g) ?? []).length <= 1;
}

export function isIp(s: string): boolean {
  return isIPv4(s) || isIPv6(s);
}

export function classifyIp(ip: string | null | undefined): IpClass {
  if (!ip) return 'invalid';
  const v4 = parseIPv4(ip);
  if (v4) {
    const [a, b] = v4;
    if (a === 10) return 'private';
    if (a === 172 && b >= 16 && b <= 31) return 'private';
    if (a === 192 && b === 168) return 'private';
    if (a === 100 && b >= 64 && b <= 127) return 'cgnat'; // RFC 6598, Carrier-Grade NAT
    if (a === 127) return 'loopback';
    if (a === 169 && b === 254) return 'linklocal';
    if (a === 0) return 'private';
    return 'public';
  }
  if (isIPv6(ip)) {
    const s = ip.toLowerCase();
    if (s === '::1') return 'loopback';
    if (/^fe[89ab]/.test(s)) return 'linklocal';
    if (/^f[cd]/.test(s)) return 'private'; // ULA fc00::/7
    return 'public';
  }
  return 'invalid';
}

/** Adresse aus dem Heimnetz (privat, Loopback, Link-Local). CGNAT zaehlt NICHT dazu – das ist Provider-Netz. */
export function isLocalIp(ip: string | null | undefined): boolean {
  const c = classifyIp(ip);
  return c === 'private' || c === 'loopback' || c === 'linklocal';
}

/** Letzten Teil einer IP maskieren, z. B. 62.155.243.55 -> 62.155.243.x */
export function maskIp(ip: string): string {
  const v4 = parseIPv4(ip);
  if (v4) return `${v4[0]}.${v4[1]}.${v4[2]}.x`;
  if (isIPv6(ip)) {
    // Nur das /48-Praefix behalten.
    const groups = ip.split(':').filter((g) => g !== '').slice(0, 3);
    return `${groups.join(':')}::x`;
  }
  return 'x';
}
