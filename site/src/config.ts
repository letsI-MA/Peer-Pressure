/**
 * Zentrale Projektdaten fuer die Webseite. Der Name wird nur hier (bzw. in
 * project.config.json) gepflegt und ueberall sonst daraus gelesen.
 */
import project from '../../project.config.json';

export const PROJECT = project;
export const SITE_NAME: string = project.name;

/** Pfad innerhalb der Seite inkl. Basis-Pfad (GitHub Pages: /Peer-Pressure/). */
export function url(path = ''): string {
  const base = import.meta.env.BASE_URL.replace(/\/$/, '');
  const p = path.replace(/^\//, '');
  if (p === '') return `${base}/`;
  return /[#?]|\.[a-z0-9]+$/i.test(p) || p.endsWith('/') ? `${base}/${p}` : `${base}/${p}/`;
}

export const REPO_URL: string = project.repo;
export const ISSUES_URL = `${project.repo}/issues/new/choose`;
/** Immer das Paket des neuesten Releases (gebaut von .github/workflows/release.yml). */
export const TOOL_DOWNLOAD_URL = `${project.repo}/releases/latest/download/PeerPressure.zip`;

/** Direktlink auf eine Issue-Vorlage aus .github/ISSUE_TEMPLATE/ (z. B. "spiel-melden.yml"). */
export function issueTemplateUrl(template: string): string {
  return `${project.repo}/issues/new?template=${encodeURIComponent(template)}`;
}
