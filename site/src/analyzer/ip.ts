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

/** IP als Zahl (fuer Range-Vergleiche). IPv6 mit eingebetteter IPv4 wird nicht unterstuetzt. */
export function ipToBigInt(ip: string): { version: 4 | 6; value: bigint } | null {
  const v4 = parseIPv4(ip);
  if (v4) return { version: 4, value: v4.reduce((acc, p) => (acc << 8n) + BigInt(p), 0n) };
  if (!isIPv6(ip)) return null;
  const parts = ip.toLowerCase().split('::');
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (parts.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...head, ...Array<string>(Math.max(0, missing)).fill('0'), ...tail];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return { version: 6, value: groups.reduce((acc, g) => (acc << 16n) + BigInt(Number.parseInt(g, 16)), 0n) };
}

/** Liegt `ip` im Netz `cidr` (z. B. "80.239.128.0/18" oder "2a01:4f8::/32")? */
export function inCidr(ip: string, cidr: string): boolean {
  const [base, lenStr] = cidr.split('/');
  const a = ipToBigInt(ip);
  const b = base ? ipToBigInt(base) : null;
  if (!a || !b || a.version !== b.version) return false;
  const bits = a.version === 4 ? 32 : 128;
  const len = lenStr === undefined ? bits : Number(lenStr);
  if (!Number.isInteger(len) || len < 0 || len > bits) return false;
  const shift = BigInt(bits - len);
  return a.value >> shift === b.value >> shift;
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
