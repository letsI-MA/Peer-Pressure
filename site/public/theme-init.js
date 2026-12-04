// Setzt das gewaehlte Farbschema, bevor die Seite gezeichnet wird (verhindert Aufblitzen).
// Gespeichert wird nur die Einstellung "light" oder "dark" im localStorage dieses Browsers –
// und nur, wenn du den Umschalter selbst benutzt hast. Kein Cookie, keine Uebertragung.
(function () {
  try {
    var t = localStorage.getItem('pp-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) {
    /* Speicher nicht verfuegbar – dann gilt die Systemeinstellung. */
  }
})();
