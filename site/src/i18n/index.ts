/**
 * Minimales i18n: Texte liegen je Sprache in einer JSON-Datei, Zugriff per
 * Punkt-Pfad ("analyzer.verdict.ok.title") mit {platzhaltern}.
 */
import de from './de.json';

export type Messages = typeof de;
export type Locale = 'de';

const DICTS: Record<Locale, Messages> = { de };

export function getMessages(locale: string = 'de'): Messages {
  return DICTS[locale as Locale] ?? de;
}

export type Params = Record<string, string | number | null | undefined>;

export function format(template: string, params: Params = {}): string {
  return template.replace(/\{(\w+)\}/g, (_, k: string) => {
    const v = params[k];
    return v === null || v === undefined ? '' : String(v);
  });
}

/** Erzeugt eine Uebersetzungsfunktion fuer eine Sprache. Fehlende Schluessel liefern den Schluessel selbst. */
export function createT(locale: string = 'de') {
  const dict = getMessages(locale) as unknown as Record<string, unknown>;
  return (key: string, params?: Params): string => {
    const value = key.split('.').reduce<unknown>(
      (node, part) => (node && typeof node === 'object' ? (node as Record<string, unknown>)[part] : undefined),
      dict,
    );
    return typeof value === 'string' ? format(value, params) : key;
  };
}

/** Zahlen im deutschen Format (Komma). */
export function fmtNum(v: number | null | undefined, digits = 1, locale = 'de'): string {
  if (v === null || v === undefined || Number.isNaN(v)) return '–';
  return v.toLocaleString(locale, { minimumFractionDigits: 0, maximumFractionDigits: digits });
}
