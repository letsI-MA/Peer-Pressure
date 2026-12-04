import { isIp } from './ip.ts';

/** Texte, mit denen die Tools einen nicht antwortenden Hop kennzeichnen. */
const NO_REPLY = /^(\?\?\?|\*|(\*\s*)+|no response from host|request timed out\.?|zeit(ue|ü)berschreitung.*)$/i;

export interface HostField {
  host: string | null;
  ip: string | null;
  noReply: boolean;
}

/**
 * Zerlegt eine Host-Angabe in Hostname und IP.
 *  "fritz.box (192.168.178.1)" -> host + ip   (mtr -b)
 *  "fritz.box [192.168.178.1]" -> host + ip   (pathping)
 *  "62.155.243.55"             -> nur ip
 *  "p3e9bf337.dip0.t-ipconnect.de" -> nur host (WinMTR / mtr ohne -b)
 */
export function parseHostField(raw: string): HostField {
  const s = raw.trim();
  if (s === '' || NO_REPLY.test(s)) return { host: null, ip: null, noReply: true };
  const m = /^(.*?)\s*[([]([0-9a-fA-F:.]+)[)\]]$/.exec(s);
  if (m && m[2] && isIp(m[2])) {
    const host = (m[1] ?? '').trim();
    return { host: host && host !== m[2] ? host : null, ip: m[2], noReply: false };
  }
  if (isIp(s)) return { host: null, ip: s, noReply: false };
  return { host: s, ip: null, noReply: false };
}

/** Zahl aus einem Log-Feld lesen ("12.3", "0.0%", "7ms"). Liefert null, wenn nicht lesbar. */
export function num(s: string | number | null | undefined): number | null {
  if (s === null || s === undefined) return null;
  if (typeof s === 'number') return Number.isFinite(s) ? s : null;
  const cleaned = s.trim().replace(/%|ms$/gi, '').replace(',', '.');
  if (cleaned === '' || cleaned === '-' || cleaned === '---') return null;
  const v = Number(cleaned);
  return Number.isFinite(v) ? v : null;
}

export function round1(v: number): number {
  return Math.round(v * 10) / 10;
}

/** Verlust aus gesendet/empfangen berechnen (genauer als gerundete Prozentspalten). */
export function lossFrom(sent: number | null, recv: number | null, fallback: number): number {
  if (sent && sent > 0 && recv !== null && recv >= 0 && recv <= sent) {
    return round1(((sent - recv) / sent) * 100);
  }
  return fallback;
}

export function splitLines(text: string): string[] {
  return text.replace(/^﻿/, '').split(/\r?\n/);
}
