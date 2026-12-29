import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..');
/** Without it, the pages are all there, but the app can't calculate. */
export const hasModule = existsSync(join(root, 'wasm/xipher.wasm'));

/** Builds the site as a release would do it. */
export function buildSite(version = 'v98.7.65'): { folder: string; remove: () => void } {
  const folder = mkdtempSync(join(tmpdir(), 'xipher-web-'));
  execFileSync(process.execPath, [join(root, 'build.ts'), folder], { env: { ...process.env, XIPHER_VERSION: version, XIPHER_WITHOUT_WASM: hasModule ? '' : '1' }, stdio: ['ignore', 'ignore', 'inherit'] });
  return { folder, remove: () => rmSync(folder, { recursive: true, force: true }) };
}
