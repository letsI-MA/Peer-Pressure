# PeerPressure Mess-Tool (Windows)

Findet die Verbindung deines Spiels und misst Paketverlust, Latenz und Jitter pro Hop –
ähnlich wie WinMTR, aber mit Hilfe bei der Wahl des richtigen Servers. Das Ergebnis
wertest du im [Analyzer](https://letsI-MA.github.io/Peer-Pressure/analyzer/) aus.

- **Keine Adminrechte** für die Messung, keine Installation.
- **Nichts wird automatisch verschickt.** Ergebnisse landen nur auf deinem PC.
- Netz-Infos (Hostnamen, AS-Nummern per DNS bei Team Cymru) nur, wenn du zustimmst.
  Private Adressen werden nie nachgeschlagen.
- Ein einziges, kommentiertes Skript: [`PeerPressure.ps1`](PeerPressure.ps1). Lies gern rein.

## Benutzung

**Download:** [`PeerPressure.zip`](https://github.com/letsI-MA/Peer-Pressure/releases/latest/download/PeerPressure.zip)
(neueste Version, mit Netz- und Spieldaten) – entpacken, fertig.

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
| `-Protocol`  | `TCP` (Standard) oder `UDP` – bei UDP keine TCP-Ersatzmessung |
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

## UDP-Spiele

Bei UDP zeigt Windows die Gegenstelle nicht an. Hat das gewählte Programm keine
TCP-Verbindungen (oder du tippst `U` in der Kandidatenliste), bietet das Tool an:

1. **Bekannte Server** des Spiels aus [`data/games.json`](../data/games.json).
2. **Kurze Aufzeichnung mit pktmon** (in Windows 10 ab 2004 und Windows 11 enthalten),
   nur nach ausdrücklicher Zustimmung:
   - Windows fragt nach Adminrechten; die Aufzeichnung läuft in einem zweiten Fenster,
     die Messung danach wieder ohne Adminrechte.
   - Filter: nur UDP auf den lokalen Ports des Programms, 15 Sekunden,
     je Paket nur die ersten 80 Bytes (Adressen und Ports).
   - Die Aufzeichnung liegt kurz im Temp-Ordner und wird sofort nach der Auswertung gelöscht.
     Übrig bleiben nur Gegenstellen (IP + Port) und Paketzahlen.
   - Ist pktmon schon anderweitig aktiv (Aufzeichnung oder Filter), wird nichts verändert.
   - Filter und Aufzeichnung werden auch bei Abbruch wieder entfernt.
3. **Anleitung für den Ressourcenmonitor**, um die Adresse selbst zu finden.

Die Kandidaten werden wie bei TCP mit Begründung bewertet: dauerhafter Datenstrom in
beide Richtungen zählt viel, Systemdienste (DNS, mDNS, SSDP …) und Web-Ports wenig.

## Grenzen

- Router dürfen Pings drosseln – Verlust nur an einem Zwischen-Hop ist meist harmlos.
  Der Analyzer berücksichtigt das.

## Tests

```powershell
.\scripts\test-tool.ps1      # Pester-Tests (mit -Analyze zusätzlich PSScriptAnalyzer)
.\scripts\package-tool.ps1   # Download-Paket nach dist-release\PeerPressure.zip
```

Geschrieben für Pester 3.4 (in Windows 10/11 enthalten), läuft auch mit Pester 4.
