# Testdaten

Realistisch aufgebaute, aber **synthetische** Beispiel-Logs. Hostnamen folgen
den echten Namensschemata der Netze (z. B. `*.dtag.de`, `*.ip.twelve99.net`),
die konkreten Adressen, Routen und Messwerte sind jedoch ausgedacht und
belegen nichts über reale Netze oder Provider.

| Datei                          | Format        | Fall                                  |
|--------------------------------|---------------|---------------------------------------|
| winmtr-ok.txt                  | WinMTR        | alles ok, ein stummer Hop             |
| winmtr-ratelimit.txt           | WinMTR        | Rate-Limiting-Falle (Zwischen-Hops)   |
| winmtr-isp.txt                 | WinMTR        | Verlust ab erstem Provider-Hop        |
| mtr-rwbz-peering.txt           | mtr -rwbz     | Peering-Problem (Übergabe AS3320→AS1299) |
| mtr-r-wlan.txt                 | mtr -r        | Heimnetz/WLAN: Verlust + Jitter ab Hop 1 |
| mtr-json-ok.json               | mtr --json -z | alles ok, wenige Messungen            |
| mtr-json-no-icmp.json          | mtr --json    | Ziel antwortet nicht auf ICMP         |
| pathping-de-peering.txt        | pathping (DE) | Peering-Problem, nur rDNS             |
| pathping-en-ok.txt             | pathping (EN) | alles ok, -n, stummer Hop             |
| peerpressure-ok.json           | eigenes Tool  | alles ok, mit TCP-Messung             |
| peerpressure-no-icmp-tcp.json  | eigenes Tool  | Ziel ohne ICMP, TCP ok                |
| peerpressure-batch.json        | eigenes Tool  | Sammeldatei: Spielziel + Vergleichsziel 1.1.1.1 |
