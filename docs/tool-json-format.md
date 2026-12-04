# Austauschformat `peerpressure-trace` (Version 1)

Ausgabe des Mess-Tools, Eingabe für den Analyzer. Alle Zeiten in Millisekunden.

```json
{
  "format": "peerpressure-trace",
  "version": 1,
  "tool": { "name": "PeerPressure", "version": "0.1.0" },
  "startedAt": "2026-11-28T20:15:03+01:00",
  "durationSec": 300,
  "intervalMs": 1000,
  "anonymized": false,
  "target": {
    "ip": "80.239.145.96",
    "host": null,
    "port": 55021,
    "protocol": "TCP",
    "gameId": "ffxiv",
    "process": "ffxiv_dx11.exe"
  },
  "asLookup": true,
  "hops": [
    { "hop": 1, "ip": "192.168.178.1", "host": "fritz.box", "asn": null,
      "sent": 300, "recv": 300, "lossPct": 0,
      "last": 1, "best": 0, "avg": 1, "worst": 4, "stdev": 0.5 }
  ],
  "tcp": { "port": 55021, "sent": 60, "ok": 60, "lossPct": 0,
           "best": 17, "avg": 18.4, "worst": 31, "stdev": 2.1 }
}
```

| Feld            | Pflicht | Beschreibung                                              |
|-----------------|---------|-----------------------------------------------------------|
| `format`        | ja      | immer `peerpressure-trace`                                |
| `version`       | ja      | `1`; inkompatible Änderungen erhöhen die Version           |
| `target.ip`     | ja      | gemessene Ziel-IP                                         |
| `target.gameId` | nein    | ID aus `data/games.json`                                  |
| `asLookup`      | nein    | `true`, wenn der Nutzer dem AS-Lookup zugestimmt hat      |
| `hops[]`        | ja      | ein Eintrag pro TTL; nicht antwortend: `ip` und `host` = `null`, `recv` = 0 |
| `tcp`           | nein    | TCP-Connect-Messung zum Zielport, `null` wenn nicht gemessen |

Zusätzliche optionale Felder:

- `target.role`: `"game"` (gewähltes Ziel) oder `"reference"` (Vergleichsziel, z. B. 1.1.1.1)
- `hops[].asName`: Name des AS, wenn der Nutzer dem AS-Lookup zugestimmt hat
- `hops[].redacted`: nur in anonymisierten Dateien – `"private"` (Heimnetz, `ip`/`host` = `null`),
  `"isp"` (erste Provider-Hops, `ip` maskiert wie `62.155.245.x`) oder `"self"` (eigene öffentliche IP).
  Solche Hops haben geantwortet und zählen nicht als stumm.

## Sammeldatei `peerpressure-batch` (mehrere Ziele)

Das Tool misst mehrere Ziele **nacheinander** und speichert sie gemeinsam:

```json
{
  "format": "peerpressure-batch",
  "version": 1,
  "tool": { "name": "PeerPressure", "version": "0.1.0" },
  "traces": [ { "format": "peerpressure-trace", "version": 1, "...": "..." } ]
}
```

Der Name des messenden Rechners und die lokale IP werden bewusst **nicht**
gespeichert.
