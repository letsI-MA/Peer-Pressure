# Daten beitragen

PeerPressure funktioniert mit **jedem** Spiel und Netz. Die Daten in [`data/`](../data/) machen
Ergebnisse nur verständlicher: Sie geben Netzen einen Namen, helfen dem Mess-Tool, die
Spielverbindung zu erkennen, und liefern belegte Hinweise. Lizenz der Daten: CC BY 4.0.

| Datei | Inhalt | Schema |
|-------|--------|--------|
| [`networks.json`](../data/networks.json) | Netze (AS): Name, Art, AS-Nummern, Router-Domains, IP-Bereiche, Hinweise, bekannte Probleme | [`schema/networks.schema.json`](../data/schema/networks.schema.json) |
| [`games.json`](../data/games.json) | Spiele/Dienste: Programmnamen, Ports, Server, Netze, Beobachtungen | [`schema/games.schema.json`](../data/schema/games.schema.json) |

## Grundregeln

1. **Keine Behauptung ohne Beleg.** Jede Angabe braucht eine Quelle mit Datum (`sources`).
   Für Aussagen über Probleme einzelner Anbieter (z. B. ein überlasteter Übergang zwischen zwei
   Netzen) nur öffentliche Quellen: Stellungnahmen der Netze, Störungsmeldungen, Fachpresse.
2. **Sachlich bleiben.** Beschreiben, was belegt ist – nicht bewerten, nicht zuspitzen.
3. **AS-Nummern nur verifiziert.** Prüfen über [PeeringDB](https://www.peeringdb.com) oder die
   Registry (RIPE, ARIN …). Was noch nicht geprüft ist, bekommt `"asnStatus": "unverified"` und
   erscheint auf der Webseite als „zu verifizieren“. Nicht raten.
4. **Keine persönlichen Daten.** Keine eigenen IP-Adressen, Rechnernamen oder Kundenkennungen –
   auch nicht in Beispielen oder Issues.

## Netze (`networks.json`)

```json
{
  "id": "netcologne",
  "name": "NetCologne",
  "type": "isp",
  "country": "DE",
  "asn": [8422],
  "asnStatus": "verified",
  "rdns": ["netcologne.de"],
  "sources": [{ "url": "https://www.peeringdb.com/asn/8422", "title": "PeeringDB AS8422", "date": "2026-12-04" }]
}
```

- `id`: klein, mit Bindestrichen, stabil (wird verlinkt und in `games.json` verwendet).
- `type`: `isp` (Zugangsanbieter), `carrier` (Transit), `cloud`, `cdn`, `game`, `hoster`, `ixp`, `other`.
  Das Mess-Tool nutzt die Art bei der Bewertung: `cdn` zählt als „eher nicht der Spielserver“,
  `game` als „eher schon“.
- `rdns`: Domains, die in den Router-Namen dieses Netzes vorkommen (ohne führenden Punkt).
  Nur eintragen, was tatsächlich beobachtet wurde. Bisher geprüft per Reverse-DNS der
  Peering-Adressen, die das Netz selbst bei PeeringDB (DE-CIX, AMS-IX, LINX) angibt.
- `ranges`: IP-Bereiche **nur aus offiziellen Listen** des Netzes (z. B. Cloudflare, Fastly)
  oder aus PeeringDB (Peering-LANs der Internet-Knoten). Bereiche verschiedener Netze dürfen
  sich nicht überschneiden.
- `issues`: bekannte Probleme, jeweils mit `summary`, optional `with` (IDs der anderen Netze),
  `since`/`until` und **mindestens einer Quelle**. Der Analyzer zeigt ein Problem nur an, wenn
  die beteiligten Netze im gemessenen Weg vorkommen.

## Spiele (`games.json`)

- `processes`: Programmnamen mit `.exe`, damit das Mess-Tool das Spiel mit Namen anzeigt.
- `connections`: Protokoll und Ports, z. B. `"54992-54994, 55021-55040"` oder `"3074"`.
  `status`: `verified` (mit Quelle), `observed` (eigene Messung), `unverified`.
- `servers`: Region, einzelne Adressen (`ips`) und Bereiche (`ranges`). Bereiche sind besonders
  bei UDP-Spielen hilfreich, weil Windows dort die Gegenstelle nicht anzeigt.
- `networks`: IDs aus `networks.json`, über die die Server angebunden sind.
- `observations`: **eigene, datierte Messungen** (z. B. ein Traceroute). Nur beschreiben, was
  gemessen wurde – keine Schlüsse über die Qualität eines Anbieters. Auf der Webseite als
  „beobachtet“ gekennzeichnet.
- `todo`: was noch fehlt oder zu prüfen ist.

## Prüfen und einreichen

```sh
npm install
npm run validate:data   # Schema + inhaltliche Regeln
npm test                # enthält dieselbe Prüfung
```

Die Prüfung meldet u. a. doppelte IDs, AS-Nummern oder Domains, ungültige oder sich
überschneidende IP-Bereiche, unbekannte Netz-Verweise, fehlende Quellen und Daten in der Zukunft.

Einreichen geht auf zwei Wegen:

- **Issue** mit einer der Vorlagen („Spiel/Dienst melden“, „Netz-Info melden“, „Fehler in den
  Daten“) – kein Git nötig. Das Mess-Tool erzeugt für unbekannte Spiele einen fertigen Vorschlag.
- **Pull Request** mit Änderungen an `data/` – bitte `updated` auf das aktuelle Datum setzen.
