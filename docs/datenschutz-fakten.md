# Technische Fakten für die Datenschutzerklärung

Grundlage für den eigenen Text auf `site/src/pages/datenschutz.astro`. Keine Rechtsberatung –
bitte selbst prüfen bzw. prüfen lassen.

## Webseite

- **Hosting:** GitHub Pages (GitHub Inc.). GitHub verarbeitet beim Abruf technische
  Daten (u. a. IP-Adressen) in Server-Logs.
- **Keine Cookies, kein Tracking,** keine Analyse-Dienste, keine externen Schriften,
  Skripte oder CDNs. Eine Content-Security-Policy erzwingt das technisch.
- **localStorage:** nur der Schlüssel `pp-theme` (gewähltes Farbschema), und nur, wenn
  der Nutzer den Umschalter selbst benutzt.
- **Analyzer:** eingefügte Messungen und gewählte Dateien werden ausschließlich lokal
  im Browser verarbeitet, nichts wird hochgeladen oder gespeichert.
- **Optionaler Netz-Lookup:** nur nach ausdrücklicher Zustimmung im Analyzer sendet der
  Browser öffentliche Router-/Server-IP-Adressen aus der Messung an die RIPEstat Data API
  (RIPE NCC, Amsterdam, `stat.ripe.net`). Technisch bedingt erhält RIPE NCC dabei auch die
  IP-Adresse des Nutzers. Private Adressen, die vom Nutzer angegebene eigene IP und
  anonymisierte Hops werden nie gesendet. Ergebnisse bleiben nur im Arbeitsspeicher.
- **Links** zu GitHub (Quellcode, Issue-Formulare) führen auf externe Seiten.

## Mess-Tool (Windows)

- Läuft lokal, speichert Ergebnisse nur als Datei auf dem PC des Nutzers.
- Optionaler AS-Lookup (Team Cymru per DNS oder RIPEstat) nur nach Zustimmung.
- Kein automatischer Versand von Daten.
