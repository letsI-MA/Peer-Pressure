# Testdaten

Die meisten Logs sind realistisch aufgebaut, aber **synthetisch**. Hostnamen folgen
den echten Namensschemata der Netze (z. B. `*.dtag.de`, `*.ip.twelve99.net`),
die konkreten Adressen, Routen und Messwerte sind jedoch ausgedacht und
belegen nichts über reale Netze oder Provider.

Ausnahme: Dateien mit `real-` stammen aus **echten Messungen des Projekts**
(04.12.2026, Telekom-Anschluss → FFXIV-EU-Server, `mtr -rwbz -c 300`). Anonymisiert:
Rechnername (`pc`) und die Kundenpool-Adresse an Hop 2 (ersetzt durch 203.0.113.1,
einen Dokumentations-Bereich). Alles andere ist unverändert. Sie zeigen typische
Rate-Limiting-Muster – kein Beleg für ein Problem der beteiligten Netze.

| Datei                          | Format        | Fall                                  |
|--------------------------------|---------------|---------------------------------------|
| winmtr-ok.txt                  | WinMTR        | alles ok, ein stummer Hop             |
| winmtr-ratelimit.txt           | WinMTR        | Rate-Limiting-Falle (Zwischen-Hops)   |
| winmtr-isp.txt                 | WinMTR        | Verlust ab erstem Provider-Hop        |
| mtr-rwbz-peering.txt           | mtr -rwbz     | Peering-Problem (Übergabe AS3320→AS1299) |
| mtr-r-wlan.txt                 | mtr -r        | Heimnetz/WLAN: Verlust + Jitter ab Hop 1 |
| real-mtr-ratelimit.txt         | mtr -rwbz     | **echt:** Rate-Limiting an zwei Zwischen-Hops, Ziel 0 % |
| real-mtr-tcp-ecmp.txt          | mtr --tcp     | **echt:** Mehrwege-Zeilen (ECMP), gekürzte Werte, Ausreißer |
| mtr-json-ok.json               | mtr --json -z | alles ok, wenige Messungen            |
| mtr-json-no-icmp.json          | mtr --json    | Ziel antwortet nicht auf ICMP         |
| pathping-de-peering.txt        | pathping (DE) | Peering-Problem, nur rDNS             |
| pathping-en-ok.txt             | pathping (EN) | alles ok, -n, stummer Hop             |
| peerpressure-ok.json           | eigenes Tool  | alles ok, mit TCP-Messung             |
| peerpressure-no-icmp-tcp.json  | eigenes Tool  | Ziel ohne ICMP, TCP ok                |
| peerpressure-batch.json        | eigenes Tool  | Sammeldatei: Spielziel + Vergleichsziel 1.1.1.1 |
