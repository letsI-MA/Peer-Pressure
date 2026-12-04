# Roadmap

## Phase 1 – jetzt

1. ✅ Analyzer: Parser (WinMTR, mtr report/json, pathping, eigenes Tool inkl.
   Sammeldatei), Auswertung, Anonymisierung, Opt-in-Lookup (RIPEstat), Tests
2. ✅ Webseite (Ratgeber) mit eingebundenem Analyzer; „Netze & Spiele“, „Mitmachen“
3. Mess-Tool Phase A (PowerShell)
   a. ✅ Prozessauswahl (alle Prozesse mit Verbindungen), TCP-Heuristik, Messung,
      mehrere Ziele nacheinander, Vergleichsziel, games.json-Vorschlag
   b. ✅ UDP (Ranges aus /data, optional pktmon mit Admin, Ressourcenmonitor-Anleitung)
4. ✅ Daten: `networks.json` (Schwerpunkt), `games.json` (klein) + Schemas,
   Issue-Vorlagen, Contribution-Guide
5. ✅ CI: Tests, Datenvalidierung, Pester/PSScriptAnalyzer (Windows), Deploy auf GitHub Pages,
   Release-ZIP des Mess-Tools per Versions-Tag

## Später (bewusst noch nicht umgesetzt)

- **Community-Daten:** anonymisierte Ergebnisse freiwillig einreichen;
  Auswertung pro Provider / Spiel / Tageszeit (z. B. Cloudflare Workers + D1).
  Erfordert Datenschutzkonzept, Missbrauchsschutz und Moderation.
- **Englische Übersetzung** (`/en/`), Struktur ist bereits i18n-fähig.
- **Mess-Tool Phase B:** kleine C#-EXE mit GUI, gleiche JSON-Ausgabe.
- Code-Signatur für das PowerShell-Skript.
