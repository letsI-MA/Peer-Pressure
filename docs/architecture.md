# Architektur

## Grundprinzipien

- **Statisch & kostenlos hostbar** (GitHub Pages / Cloudflare Pages), kein Backend.
- **Datenschutz first:** Messdaten verlassen nie den Browser bzw. PC. Kein
  Tracking, keine Cookies, keine externen Fonts/CDNs.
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
Text/Datei ──► detectFormat ──► Parser (je Format) ──► Trace
                                                         │
                              NetworkDb (data/asn.json) ─┤
                                                         ▼
                                                     analyze() ──► Analysis
                                                         │
                                      anonymize() ◄──────┤
                                                         ▼
                                         formatText / formatMarkdown
```

Details zu Regeln und Ergebnis-Codes: [analyzer.md](analyzer.md).
Austauschformat des Mess-Tools: [tool-json-format.md](tool-json-format.md).
