import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { site } from './site.ts';

/** Added to the site after the build, or sent on by the host. */
const ELSEWHERE = ['charts', 'xkms/xkms.example.yaml'];

const idsIn = (markup: string): string[] => [...markup.matchAll(/\sid="([^"]+)"/g)].map(([, id]) => id!);

/** The host reads two files: headers for addresses, and addresses that lead to others. */
function checkHost(folder: string, files: Set<string>): string[] {
  const exists = (path: string): boolean => {
    const name = path.slice(1);
    return name.endsWith('*') ? [...files].some((file) => file.startsWith(name.slice(0, -1))) : files.has(!name || name.endsWith('/') ? `${name}index.html` : name);
  };
  const linesOf = (name: string): string[] => readFileSync(join(folder, name), 'utf8').split('\n').filter((line) => line.trim() && !line.startsWith('#'));
  const problems: string[] = [];
  const redirects = linesOf('_redirects').map((line) => line.trim().split(/\s+/));
  for (const [from = '', to = '', status = ''] of redirects) {
    if (!from.startsWith('/') || !/^30[1278]$/.test(status)) problems.push(`_redirects: "${from} ${to} ${status}" is not a rule`);
    if (exists(from)) problems.push(`_redirects: ${from} exists, and nobody would ever see it`);
    if (to.startsWith('/') && !exists(to)) problems.push(`_redirects: ${to} does not exist`);
  }
  const paths = linesOf('_headers').filter((line) => !/^\s+[\w-]+: \S/.test(line));
  for (const path of paths) {
    if (!/^\/[^\s#]*$/.test(path)) problems.push(`_headers: "${path}" is not an address`);
    else if (!exists(path) && !redirects.some(([from]) => from === path)) problems.push(`_headers: ${path} does not exist`);
    if (paths.indexOf(path) !== paths.lastIndexOf(path)) problems.push(`_headers: ${path} is there twice`);
  }
  return problems;
}

/** Every link inside the site has to lead somewhere, down to the heading. Files for agents count as well. */
export function checkSite(folder: string, pages: Map<string, string>): void {
  // Names from a list, because the disks of many computers don't care about capital letters, and the host does.
  const files = new Set(
    readdirSync(folder, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => relative(folder, join(entry.parentPath, entry.name)).replaceAll(sep, '/')),
  );
  const problems = new Set(checkHost(folder, files));
  const ids = new Map([...pages].map(([path, markup]) => [path, new Set(idsIn(markup))]));
  const markdown = readFileSync(join(folder, 'docs.md'), 'utf8');
  ids.set('docs.md', new Set([...markdown.matchAll(/^<a id="([^"]+)"><\/a>/gm)].map(([, id]) => id!)));

  function check(from: string, address: string): void {
    const base = site.url(from);
    const url = new URL(address.replaceAll('&amp;', '&'), base);
    if (url.origin !== site.origin) return;
    const path = decodeURIComponent(url.pathname.slice(1));
    if (ELSEWHERE.some((start) => path.startsWith(start))) return;
    const page = path.endsWith('index.html') ? path.slice(0, -'index.html'.length) : path;
    const id = decodeURIComponent(url.hash.slice(1));
    if (!ids.has(page) && !files.has(path)) problems.add(`${from || 'start page'}: ${address} does not exist`);
    // The app reads keys, ciphertext and more from the end of its own address.
    else if (id && ids.has(page) && !ids.get(page)!.has(id) && !/^(X\w\w_|xck=|xe=)/.test(id)) problems.add(`${from || 'start page'}: ${address} has no such place`);
  }

  for (const [path, markup] of pages) {
    const name = path || 'start page';
    const seen = idsIn(markup);
    for (const id of new Set(seen.filter((other, index) => seen.indexOf(other) !== index))) problems.add(`${name}: the id "${id}" is there twice`);
    for (const [, address] of markup.matchAll(/\s(?:href|src|data-index|data-search|data-markdown|content(?=="https:))="([^"]+)"/g)) check(path, address!);
    for (const [, names] of markup.matchAll(/\s(?:aria-controls|aria-labelledby|aria-describedby|for)="([^"]+)"/g))
      for (const id of names!.split(' ')) if (!seen.includes(id)) problems.add(`${name}: nothing has the id "${id}"`);
    if (/\sstyle="/.test(markup)) problems.add(`${name}: the policy of the site forbids styles inside of tags`);
    if (/<script(?![^>]*(?:\ssrc=|speculationrules|ld\+json))/.test(markup)) problems.add(`${name}: the policy of the site forbids scripts inside of pages`);
  }

  for (const name of files) {
    if (!/\.(md|txt|json)$|api-catalog$/.test(name) || name.startsWith('assets/')) continue;
    const text = readFileSync(join(folder, name), 'utf8');
    for (const [address] of text.matchAll(/https:\/\/xipher\.org[^\s"'`)>\]*]*/g)) if (!address.includes('?')) check(name, address.replace(/[.,;:]+$/, ''));
    if (name === 'docs.md') for (const [, address] of text.matchAll(/\]\((#[^)]+)\)/g)) check(name, address!);
  }
  if (problems.size) throw new Error(`The site has problems:\n${[...problems].join('\n')}`);
}
