# Analyzer

Code: [`site/src/analyzer/`](../site/src/analyzer/) · Tests: [`site/tests/`](../site/tests/)

## Unterstützte Formate

| Format       | Erkennung                                   | Besonderheiten                                  |
|--------------|---------------------------------------------|-------------------------------------------------|
| `winmtr`     | „WinMTR“ oder Tabellenkopf `Sent`/`Recv`    | nur Hostname *oder* IP, ganzzahlige ms          |
| `mtr-report` | `HOST: … Loss%` oder Hop-Zeilen `N.\|--`    | Spalten aus HOST-Zeile, AS-Spalte mit `-z`      |
| `mtr-json`   | JSON mit `report.hubs`                      | `count` als Zahl oder String                    |
| `pathping`   | Zeilen `x/ y = z%  x/ y = z%`               | DE + EN; nur mittlerer RTT; Verlust „Quelle zum Abs.“ |
| `peerpressure` | JSON mit `"format": "peerpressure-trace"` | siehe [tool-json-format.md](tool-json-format.md) |

## Regeln der Auswertung

Schwellwerte stehen zentral in `THRESHOLDS` (`analyze.ts`).

1. **Endpunkt:** das Ziel, oder – falls es nicht antwortet – der letzte antwortende Hop.
2. **Verlustkette:** Liegt der Verlust am Endpunkt bei ≥ 2 %, wird rückwärts
   gesucht, solange Hops mindestens `max(2 %, 50 % des End-Verlusts)` zeigen.
   Stumme Hops (`???`) unterbrechen die Kette nicht. Der erste Hop der Kette
   ist der Ort, an dem das Problem beginnt.
3. **Rate-Limiting:** Verlust ≥ 2 % an einem Hop außerhalb der Kette → harmlos.
4. **Ziel ohne ICMP:** Ziel antwortet zu 100 % nicht → Hinweis, TCP/UDP-Messung
   empfehlen. Liegt eine TCP-Messung vor (eigenes Tool), entscheidet diese.
5. **Jitter:** StDev (≥ 5 ms mittel, ≥ 15 ms hoch) oder ersatzweise
   Worst − Avg (≥ 30 / ≥ 80 ms). Gleiche Kettenlogik wie beim Verlust. Hoher
   Jitter ohne Verlust wird ebenfalls lokalisiert.
6. **Rollen:** führende private Adressen / Router-Namen = Heimnetz; erster
   öffentlicher Hop bestimmt das Provider-Netz (AS aus Log oder rDNS-Domain
   aus `data/asn.json`); CGNAT (100.64/10) gehört zum Provider.

## Netze benennen

Reihenfolge (`networks.ts`, `lookup.ts`):

1. **AS aus dem Log** (mtr `-z`, eigenes Tool)
2. **lokales Mapping** aus `data/networks.json`: rDNS-Domain, dann IP-Range
3. **nur mit Opt-in:** RIPEstat Data API (`prefix-overview`) direkt aus dem
   Browser. `lookupCandidates()` liefert vorab die Liste der IPs, die gesendet
   würden – die UI zeigt sie vor der Zustimmung. Ausgeschlossen sind private,
   CGNAT-, Link-Local-Adressen, die eigene IP (`exclude`) und maskierte Hops.
   Cache nur im Speicher.

Ist ein beteiligtes Netz in `networks.json` bekannt, erscheinen Hinweise:
`target_network` (Zielnetz benannt, inkl. Verifizierungsstatus) und
`known_issue` (bekanntes Problem eines Netzes, ggf. nur in Kombination mit
einem anderen Netz im selben Pfad – mit Quellen und Datum).

## Ergebnis (`verdict`)

| Code             | Bedeutung                                                     |
|------------------|---------------------------------------------------------------|
| `ok`             | keine Auffälligkeiten                                         |
| `home`           | Problem beginnt im Heimnetz (Router/WLAN/LAN)                 |
| `isp`            | Problem beginnt im Netz des eigenen Providers                 |
| `handover`       | an der Übergabe zwischen Netz `networks.from` und `networks.to` |
| `transit`        | innerhalb eines Transit-Netzes (`networks.to`)                |
| `target-network` | innerhalb des Zielnetzes                                      |
| `unlocalized`    | nach dem Provider, ohne Netz-Infos nicht genauer bestimmbar   |
| `target-no-icmp` | Ziel antwortet nicht auf ICMP, Weg davor unauffällig          |

`severity`: `ok` · `info` · `warn` (2–5 % Verlust, hoher Jitter) · `bad` (≥ 5 %).

## Hinweise (`findings[].code`)

`persistent_loss`, `ratelimit`, `silent_hops`, `target_no_icmp`,
`loss_only_at_target`, `jitter`, `home_latency`, `few_samples`, `tcp_ok`,
`tcp_loss`, `no_as_info`, `target_network`, `known_issue` – jeweils mit
`params` für die Übersetzung (`known_issue` zusätzlich mit `issue` samt Quellen).

## Mehrere Ziele

`parseTraces()` liest Sammeldateien des Tools (`peerpressure-batch`), z. B.
Spielserver + Vergleichsziel. Jeder Trace wird einzeln mit `analyze()`
ausgewertet; `trace.meta.targetRole` ist `game` oder `reference`.

## Anonymisierung

Entfernt: Rechnername, private/CGNAT/Link-Local-Adressen, Router-Namen, die
eigene öffentliche IP (auch kodiert in Hostnamen: `1-2-3-4`, `4-3-2-1`, Hex),
Hostnamen der ersten zwei öffentlichen Hops (IPs auf /24 maskiert).
Erhalten: Backbone-Hops, Ziel, AS-Nummern, Messwerte.
