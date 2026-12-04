// @ts-check
import { readFileSync } from 'node:fs';
import { defineConfig } from 'astro/config';

/** Zentrale Projekt-Einstellungen (Name, URL, Basis-Pfad). */
const project = JSON.parse(readFileSync(new URL('../project.config.json', import.meta.url), 'utf8'));

export default defineConfig({
  site: project.siteUrl,
  base: project.basePath,
  trailingSlash: 'always',
  output: 'static',
  i18n: {
    locales: project.locales,
    defaultLocale: project.defaultLocale,
    routing: { prefixDefaultLocale: false },
  },
  build: {
    // CSS als eigene Dateien ausliefern (sauberer fuer die CSP).
    inlineStylesheets: 'never',
  },
  security: {
    // Content-Security-Policy als <meta>, Astro ergaenzt Hashes fuer eigene Skripte/Styles.
    csp: {
      directives: [
        "default-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        // RIPEstat nur fuer den optionalen, zustimmungspflichtigen Netz-Lookup im Analyzer.
        "connect-src 'self' https://stat.ripe.net",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'none'",
      ],
    },
  },
  // Kein Shiki: nutzt Inline-Styles, die mit der CSP kollidieren. Code-Bloecke bleiben schlicht.
  markdown: { syntaxHighlight: false },
  devToolbar: { enabled: false },
});
