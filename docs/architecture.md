# Architektur

## Grundprinzipien

- **Statisch & kostenlos hostbar** (GitHub Pages / Cloudflare Pages), kein Backend.
- **Datenschutz first:** Messdaten verlassen nie den Browser bzw. PC. Kein
  Tracking, keine Cookies, keine externen Fonts/CDNs.
- **Externe Abfragen nur mit Opt-in:** IP→Netz-Lookups (RIPEstat im Browser,
  Team Cymru/RIPEstat im Tool) erst nach ausdrücklicher Zustimmung, mit
  Hinweis, welche IPs an wen gehen. Nie die eigene öffentliche IP oder
  private Adressen nachschlagen. Ergebnisse nur im Speicher.
- **Funktioniert mit jedem Spiel/Dienst:** Die Spieleliste ist Zusatzinfo
  (Namen, Hinweise, UDP-Ranges), keine Voraussetzung. Schwerpunkt der Daten
  sind Netze (`data/networks.json`).
- **i18n von Anfang an:** Deutsch zuerst; alle Texte in Sprachdateien. Der
  Analyzer liefert nur Codes + Parameter, die UI übersetzt.
- **Wenige Abhängigkeiten:** Astro (Build), TypeScript (Typprüfung), ajv
  (Datenvalidierung). Tests laufen mit dem eingebauten `node --test`.

## Technologie

| Bereich        | Entscheidung                                                        |
|----------------|---------------------------------------------------------------------|
| Webseite       | Astro, rein statischer Output, standardmäßig null JS im Browser     |
| Analyzer       | TypeScript-Module ohne Laufzeit-Abhängigkeiten (`site/src/analyzer`) |
| Tests          | `node --test` (Node ≥ 22.18 führt `.ts` direkt aus)                 |
| Daten          | JSON + JSON Schema (2020-12), Validierung mit ajv in CI             |
| Mess-Tool      | PowerShell 5.1-kompatibel, ohne Adminrechte                         |
| CI/Deploy      | GitHub Actions → GitHub Pages                                       |

TypeScript wird nur mit „erasable syntax“ geschrieben (keine `enum`s,
keine Parameter-Properties), damit Node die Typen einfach entfernen kann.

## Analyzer-Pipeline

```
Text/Datei ──► detectFormat ──► Parser (je Format) ──► Trace[]
                                                         │
                     optional, nur mit Opt-in: enrichTrace (RIPEstat)
                                                         │
                         NetworkDb (data/networks.json) ─┤
                                                         ▼
                                                     analyze() ──► Analysis
                                                         │
                                      anonymize() ◄──────┤
                                                         ▼
                                         formatText / formatMarkdown
```

Details zu Regeln und Ergebnis-Codes: [analyzer.md](analyzer.md).
Austauschformat des Mess-Tools: [tool-json-format.md](tool-json-format.md).
