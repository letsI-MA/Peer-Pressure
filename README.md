# PeerPressure

Guter Ping, trotzdem Lags, Rubberbanding oder Disconnects? Häufig steckt
Paketverlust durch schlechtes Peering/Routing dahinter. PeerPressure erklärt das
verständlich, hilft beim Messen und wertet Messungen (MTR, WinMTR, pathping)
direkt im Browser aus – ohne dass Daten den eigenen Rechner verlassen.

| Ordner  | Inhalt                                              |
|---------|-----------------------------------------------------|
| `site/` | Webseite (Astro, statisch) inkl. MTR-Analyzer       |
| `tool/` | Mess-Tool für Windows (PowerShell)                  |
| `data/` | Gepflegte Daten: Spiele/Dienste, Netze/AS, Provider |
| `docs/` | Entwicklerdoku, Roadmap                             |

Der Projektname ist zentral in [`project.config.json`](project.config.json) hinterlegt.

## Entwicklung

Voraussetzung: Node.js ≥ 22.18 (führt TypeScript direkt aus).

```sh
npm install
npm test          # Parser- und Analyse-Tests
npm run typecheck
```

## Lizenz

Code: MIT · Daten in `data/`: CC BY 4.0
