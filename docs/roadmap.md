# Roadmap

## Phase 1 – jetzt

1. Analyzer: Parser (WinMTR, mtr report/json, pathping, eigenes Tool), Auswertung, Anonymisierung, Tests
2. Webseite (Ratgeber) mit eingebundenem Analyzer
3. Mess-Tool Phase A (PowerShell)
4. Daten (`games.json`, `asn.json`, `providers.json`) + Schemas
5. CI: Tests, Datenvalidierung, Deploy auf GitHub Pages

## Später (bewusst noch nicht umgesetzt)

- **Community-Daten:** anonymisierte Ergebnisse freiwillig einreichen;
  Auswertung pro Provider / Spiel / Tageszeit (z. B. Cloudflare Workers + D1).
  Erfordert Datenschutzkonzept, Missbrauchsschutz und Moderation.
- **Englische Übersetzung** (`/en/`), Struktur ist bereits i18n-fähig.
- **Mess-Tool Phase B:** kleine C#-EXE mit GUI, gleiche JSON-Ausgabe.
- Code-Signatur für das PowerShell-Skript.
