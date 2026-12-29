/** Everything that somebody can ask for with the address of the app. Links from all older versions have to keep working. */

/** A host without a scheme, such as `alice.com` or `alice.com/keys`. The same as in `resolver.go`. */
export const DOMAIN = /^([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?::\d+)?(?:\/[^\s]*)?$/;
export const SCHEME = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;

/** For the own computer, http is fine. The same as in `resolver.go`. */
export const isLoopbackHost = (host: string): boolean => ['localhost', '127.0.0.1', '[::1]', '::1'].includes((host || '').toLowerCase());

/** Ciphertext waits here while somebody gets their key from a credential provider. */
export const PENDING = 'xipherPending';

/** What the app does with this address. */
export type View =
  /** Their own app: receive something, or encrypt and decrypt with the own key. */
  | { view: 'self'; problem?: string }
  /** The link of somebody else: write to them. */
  | { view: 'send'; key: string; name: string }
  /** A link with ciphertext: open it. */
  | { view: 'open'; ciphertext: string }
  /** The public key is somewhere else, and another page gets it from there. */
  | { view: 'resolve'; address: string };

function parseUrl(text: string): URL | undefined {
  try {
    return new URL(text);
  } catch {
    return undefined;
  }
}

/**
 * Links can only carry public keys, or an address where one is. Secret keys, passwords and other kinds of addresses are
 * ignored, so that nobody can plant them.
 */
function readKey(value: string | null): { key: string } | { address: string } | undefined {
  if (!value) return undefined;
  if (value.startsWith('XPK_')) return { key: value };
  if (SCHEME.test(value)) {
    const url = parseUrl(value);
    return url?.protocol === 'https:' || (url?.protocol === 'http:' && isLoopbackHost(url.hostname)) ? { address: value } : undefined;
  }
  if (isLoopbackHost(value.split('/')[0]!.split(':')[0]!)) return { address: `http://${value}` };
  return DOMAIN.test(value) ? { address: `https://${value}` } : undefined;
}

/** Signs that can't be seen, or that turn the direction of a text around. */
const HIDDEN = /[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/g;

/** A name from a link. Whoever made the link could write anything there. */
export const cleanName = (name: string | null): string => Array.from((name ?? '').replace(HIDDEN, '').trim()).slice(0, 64).join('');

export function readAddress({ search, hash }: Pick<Location, 'search' | 'hash'>): View {
  const parameters = new URLSearchParams(search);
  const name = cleanName(parameters.get('xn'));
  const problem = parameters.get('xe') ?? undefined;
  const ciphertext = parameters.get('xt');
  const target = readKey(parameters.get('xk')) ?? (ciphertext ? undefined : readKey(hash.slice(1)));
  if (target) return 'key' in target ? { view: 'send', key: target.key, name } : { view: 'resolve', address: target.address };
  if (ciphertext && isCiphertext(ciphertext)) return { view: 'open', ciphertext };
  if (hash.startsWith('#XCT_')) return { view: 'open', ciphertext: hash.slice(1) };
  return { view: 'self', problem };
}

/** True for ciphertext, and for a link that contains it. */
export function isCiphertext(text: string): boolean {
  const start = text.trimStart();
  if (start.startsWith('XCT_')) return true;
  const url = /^https?:/.test(start) ? parseUrl(start.trim()) : undefined;
  return Boolean(url) && (url!.searchParams.get('xt') || url!.hash.slice(1)).startsWith('XCT_');
}

/** Mail programs break long lines. Nothing of that belongs to the ciphertext. */
export const joinLines = (ciphertext: string): string => ciphertext.replace(/\s+/g, '');
