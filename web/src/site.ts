import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The release that the site belongs to. The release workflow names it, otherwise it is the one in the source. */
function findVersion(): string {
  const given = process.env.XIPHER_VERSION?.trim().replace(/^v/, '');
  if (given) return given;
  const [, version] = readFileSync(join(import.meta.dirname, '../../rust/Cargo.toml'), 'utf8').match(/^version\s*=\s*"([^"]+)"/m) ?? [];
  if (!version) throw new Error('rust/Cargo.toml names no version');
  return version;
}

const origin = 'https://xipher.org';
const github = 'https://github.com/shibme/xipher';

export const site = {
  name: 'Xipher',
  origin,
  github,
  releases: `${github}/releases`,
  version: findVersion(),
  /** The full address of a page, for search engines and agents. */
  url: (path = ''): string => `${origin}/${path}`,
};

/** Gives the address of something on the site, as seen from one of its pages. */
export type Link = (target?: string) => string;

/**
 * Self-hosters serve the site from folders that nobody knows here, so pages link to each other with relative
 * addresses. Only the page for missing addresses can't do that, because it is shown at every depth.
 */
export function linksFrom(path: string): Link {
  if (path === '404.html') return (target = '') => `/${target}`;
  const up = '../'.repeat(path.split('/').length - 1) || './';
  return (target = '') => (target.startsWith(`${path}#`) ? target.slice(path.length) : up + target);
}

/** The day a file was last changed, for search engines. */
export function changedOn(file: string): string {
  try {
    const day = execFileSync('git', ['log', '-1', '--format=%cs', '--', file], { cwd: import.meta.dirname, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (day) return day;
  } catch {
    // Not everybody builds this from a clone.
  }
  return new Date().toISOString().slice(0, 10);
}
