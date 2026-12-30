import { here } from './place.ts';

/** A passkey is locked until somebody unlocks it, because the browser keeps nothing of it. */
export type KeyState = 'none' | 'locked' | 'ready';

export async function keyState(): Promise<KeyState> {
  if (await hasXipherSession()) return 'ready';
  return getIdentity().provider === 'passkey' ? 'locked' : 'none';
}

/** Tells everybody on the page that there is another key, or that it has another name. */
export async function refreshIdentity(): Promise<void> {
  document.dispatchEvent(new Event('xipher-key'));
}

export const isGroup = ({ id } = getIdentity()): boolean => id?.type === 'group';

/**
 * Whose key it is. With the key of a group, a provider may send the name of the person who has signed in. A link with
 * that name would promise too much, because everybody in the group can read the answers.
 */
export function ownerName(identity = getIdentity()): string {
  return (isGroup(identity) && identity.id?.value) || identity.name.trim();
}

/** Up to two letters for a name, such as AE for Alice Example. */
export function initials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  const first = (word = ''): string => Array.from(word)[0] ?? '';
  return (first(words[0]) + (words.length > 1 ? first(words.at(-1)) : '')).toUpperCase();
}

/** The host of a credential provider, for people. */
export function providerHost(address: string): string {
  try {
    return new URL(address).host;
  } catch {
    return address;
  }
}

/** What kind of key this is, in the words of the app. */
export function kindOfKey({ managed, provider }: Identity): string {
  if (provider === 'passkey') return 'Passkey';
  if (managed) return `From ${providerHost(provider)}`;
  return localStorage.getItem('xipherSecretKind') === 'password' ? 'Password' : 'Secret key';
}

/** The public key, if nobody has to unlock anything for it. That of a passkey is still known from the last time. */
async function knownPublicKey(): Promise<string | undefined> {
  if (await hasXipherSession()) return getPublicKey();
  const [key, mode] = ['xipherPublicKey', 'xipherPublicKeyMode'].map((name) => localStorage.getItem(name));
  return getIdentity().provider === 'passkey' && key && mode === (isQuantumSafe() ? 'pq' : 'ecc') ? key : undefined;
}

/**
 * The link that others can write to. The key is behind the #, which browsers never send to a server. The name is
 * before it, so whoever sees the link can read that.
 */
export async function ownLink(): Promise<string | undefined> {
  const key = await knownPublicKey();
  const name = ownerName();
  return key && `${here()}${name && `?xn=${encodeURIComponent(name)}`}#${key}`;
}
