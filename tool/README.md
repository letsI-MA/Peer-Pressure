# PeerPressure Mess-Tool (Windows)

Findet die Verbindung deines Spiels und misst Paketverlust, Latenz und Jitter pro Hop –
ähnlich wie WinMTR, aber mit Hilfe bei der Wahl des richtigen Servers. Das Ergebnis
wertest du im [Analyzer](https://letsI-MA.github.io/peerpressure/analyzer/) aus.

- **Keine Adminrechte** nötig, keine Installation.
- **Nichts wird automatisch verschickt.** Ergebnisse landen nur auf deinem PC.
- Netz-Infos (Hostnamen, AS-Nummern per DNS bei Team Cymru) nur, wenn du zustimmst.
  Private Adressen werden nie nachgeschlagen.
- Ein einziges, kommentiertes Skript: [`PeerPressure.ps1`](PeerPressure.ps1). Lies gern rein.

## Benutzung

1. Spiel starten und auf den Server gehen.
2. Doppelklick auf **`PeerPressure-starten.cmd`**.
3. Programm aus der Liste wählen (bekannte Spiele stehen oben, grün).
4. Das Tool beobachtet die Verbindungen 10 Sekunden lang und schlägt die
   wahrscheinliche Spielverbindung vor, mit Begründung. Bestätigen oder eine andere wählen.
5. Messen lassen (Standard 5 Minuten pro Ziel, mit `Q` vorzeitig beenden).
6. Die `.json`-Datei aus `Dokumente\PeerPressure\` im Analyzer öffnen.

Die `.cmd`-Datei startet PowerShell mit `-ExecutionPolicy Bypass` – das gilt nur für
diesen einen Aufruf und ändert keine Einstellungen.

### Ohne Menü

```powershell
.\PeerPressure.ps1 -Target 80.239.145.96 -Port 55022 -Duration 600 -Reference -Lookup no
```

| Parameter    | Bedeutung                                                  |
|--------------|------------------------------------------------------------|
| `-Target`    | Ziel-IP(s), werden nacheinander gemessen                   |
| `-Port`      | Spielport – für TCP-Messung, falls das Ziel keine Pings beantwortet |
| `-Duration`  | Sekunden pro Ziel (Standard 300)                           |
| `-Reference` | zusätzlich 1.1.1.1 als Vergleichsziel                      |
| `-Lookup`    | `ask` (Standard), `yes`, `no`                              |
| `-Anonymize` | zusätzlich anonymisierte Fassung speichern                 |
| `-OutDir`    | anderer Ausgabeordner                                      |

## Ausgabe

`Dokumente\PeerPressure\peerpressure-JJJJ-MM-TT_HH-MM-SS.*`

- `.json` – für den Analyzer ([Format](../docs/tool-json-format.md)); bei mehreren Zielen eine Sammeldatei
- `.txt` – lesbare Tabelle im mtr-Format
- `-anonym.json/.txt` – ohne Heimnetz, erste Provider-Hops maskiert (zum Posten in Foren)

Hostname und lokale IP deines PCs werden nie gespeichert.

## Grenzen

- **UDP-Spiele:** Windows zeigt bei UDP keine Gegenstelle an. Das Tool erklärt, wie du die
  Server-IP im Ressourcenmonitor findest. Mehr Unterstützung folgt.
- Router dürfen Pings drosseln – Verlust nur an einem Zwischen-Hop ist meist harmlos.
  Der Analyzer berücksichtigt das.

## Tests

```powershell
Invoke-Pester .\tool\tests
```

Geschrieben für Pester 3.4 (in Windows 10/11 enthalten).
