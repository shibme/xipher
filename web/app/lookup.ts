/** Where the public key of a website can be, and how it looks there. The same rules as in rust/crates/xipher-runtime/src/resolver.rs. */
import { cleanName, isLoopbackHost, SCHEME } from './address.ts';

const WELL_KNOWN = '/.well-known/xipher';

/** Addresses of a home or an office. Nobody may use a link to look around there. */
function isPrivate(host: string): boolean {
  const name = host.toLowerCase().replace(/^\[|\]$/g, '');
  const [, ...parts] = name.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/) ?? [];
  if (parts.length) {
    const [a, b] = parts.map(Number) as [number, number];
    if (parts.some((part) => Number(part) > 255)) return true;
    return [0, 10, 127].includes(a) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  if (name.includes(':')) return name === '::' || /^fe[89ab][0-9a-f]?:/.test(name) || /^f[cd][0-9a-f]{2}:/.test(name) || name.startsWith('::ffff:');
  return name === 'localhost' || ['.localhost', '.local', '.internal', '.lan', '.home.arpa'].some((end) => name.endsWith(end));
}

/** The key can be at the address itself, or at the usual place below it. Nothing comes back if the address is not allowed. */
export function places(given: string): string[] {
  const text = given.trim();
  const host = text.split('/')[0]!.split(':')[0]!;
  const address = SCHEME.test(text) ? text : `${isLoopbackHost(host) ? 'http' : 'https'}://${text}`;
  if (!URL.canParse(address)) return [];
  const url = new URL(address);
  const isLocal = isLoopbackHost(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal)) return [];
  if (!isLocal && isPrivate(url.hostname)) return [];
  const known = new URL(url);
  known.pathname = url.pathname.replace(/\/+$/, '') + WELL_KNOWN;
  return url.pathname === '/' ? [known.href] : [url.href, known.href];
}

/** Reads a document with a name in it, or only the key. */
export function readPublished(body: string): { key: string; name: string } | undefined {
  try {
    const { publicKey, name } = JSON.parse(body) as { publicKey?: unknown; name?: unknown };
    if (typeof publicKey === 'string' && publicKey.trim().startsWith('XPK_')) return { key: publicKey.trim(), name: cleanName(typeof name === 'string' ? name : '') };
  } catch {
    // Then it is only the key.
  }
  const key = body.trim();
  return key.startsWith('XPK_') ? { key, name: '' } : undefined;
}
