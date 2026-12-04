# PeerPressure

Guter Ping, trotzdem Lags, Rubberbanding oder Disconnects? Häufig steckt
Paketverlust durch schlechtes Peering/Routing dahinter. PeerPressure erklärt das
verständlich, hilft beim Messen und wertet Messungen (MTR, WinMTR, pathping)
direkt im Browser aus – ohne dass Daten den eigenen Rechner verlassen.

| Ordner  | Inhalt                                              |
|---------|-----------------------------------------------------|
| `site/` | Webseite (Astro, statisch) inkl. MTR-Analyzer       |
| `tool/` | Mess-Tool für Windows (PowerShell)                  |
| `data/` | Gepflegte Daten: Netze/AS (Schwerpunkt), Spiele     |
| `docs/` | Entwicklerdoku, Roadmap                             |

Der Projektname ist zentral in [`project.config.json`](project.config.json) hinterlegt.

## Entwicklung

Voraussetzung: Node.js ≥ 22.18 (führt TypeScript direkt aus).

```sh
npm install
npm run dev       # Webseite lokal: http://localhost:4321/Peer-Pressure/
npm run build     # statischer Build nach site/dist
npm test          # Parser-, Analyse- und Datentests
npm run typecheck
npm run validate:data   # data/*.json gegen Schemas und Regeln prüfen
```

Analyzer-Beispiele lassen sich direkt verlinken, z. B. `/analyzer/#beispiel=peering`
(`ok`, `ratelimit`, `peering`, `wlan`, `noicmp`, `pathping`).

Mess-Tool (Windows PowerShell):

```powershell
.\scripts\test-tool.ps1      # Pester-Tests (mit -Analyze zusätzlich PSScriptAnalyzer)
.\scripts\package-tool.ps1   # Download-Paket dist-release\PeerPressure.zip
```

## Automatik (GitHub Actions)

- **CI** (`.github/workflows/ci.yml`) bei jedem Push und Pull Request: Datenprüfung, Typecheck,
  Tests, Build sowie Pester und PSScriptAnalyzer unter Windows. Ein Push auf `main`
  veröffentlicht die Webseite auf GitHub Pages, wenn alles grün ist.
- **Release** (`.github/workflows/release.yml`) bei einem Tag wie `v0.1.0`: baut
  `PeerPressure.zip` (Tool + Daten) und hängt es an ein GitHub-Release. Der Tag muss zur
  Version in `tool/PeerPressure.ps1` passen.

Daten beitragen: siehe [docs/daten.md](docs/daten.md) und [CONTRIBUTING.md](CONTRIBUTING.md).

## Lizenz

Code: MIT · Daten in `data/`: CC BY 4.0
