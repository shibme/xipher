/* The page that the command line opens to ask for the key of this browser. */
import './engine.ts';
import '../src/client/site.ts';
import { glide, one, wave } from '../src/client/dom.ts';
import { cleanName, isLoopbackHost } from './address.ts';

interface Request {
  publicKey: string;
  /** The terminal shows the same code. A page that somebody has faked can't know it. */
  code: string;
  /** Where the command waits for the answer. */
  callback: string;
  name: string;
  home: string;
}

function read({ search }: Location): Request | undefined {
  const parameters = new URLSearchParams(search);
  const [publicKey, code, callback, name, home] = ['xwa', 'state', 'cb', 'appName', 'appURL'].map((key) => parameters.get(key));
  if (!publicKey?.startsWith('XPK_') || !code || !callback || !name || !home) return undefined;
  try {
    const { protocol, hostname, port } = new URL(callback);
    const page = new URL(home);
    // The key only goes to a program on the same computer. The address is put together from known parts, nothing is taken over.
    if (protocol !== 'http:' || !isLoopbackHost(hostname) || !/^https?:$/.test(page.protocol)) return undefined;
    const host = { localhost: 'localhost', '127.0.0.1': '127.0.0.1' }[hostname] ?? '[::1]';
    return { publicKey, code, callback: `http://${host}${port && `:${Number(port)}`}`, name: cleanName(name) || 'A program', home: page.href };
  } catch {
    return undefined;
  }
}

const card = one('[data-auth]');
const status = one('[data-status]', card);
const buttons = ['approve', 'decline'].map((name) => one<HTMLButtonElement>(`[data-do=${name}]`, card)) as [HTMLButtonElement, HTMLButtonElement];

function show(step: 'ask' | 'done' | 'declined' | 'empty' | 'invalid'): void {
  glide(card, () => (card.dataset.auth = step));
  const heading = one(`[data-step=${step}] h1`, card);
  document.title = `${heading.textContent} · Xipher`;
  // Screen readers begin there. The button doesn't get the focus, so that nobody approves by accident.
  heading.focus({ preventScroll: true });
}

function say(words: string, isBusy = false): void {
  status.textContent = words;
  for (const button of buttons) button.disabled = isBusy;
}

/** The answer is in the body of the request, so it never shows up in an address or in a log. */
async function answer({ callback }: Request, path: string, fields: Record<string, string>): Promise<void> {
  for (let attempt = 1; ; attempt++) {
    try {
      const response = await fetch(new URL(path, callback), { method: 'POST', body: new URLSearchParams(fields) });
      if (response.ok) return;
      throw new Error(`The terminal answered with ${response.status}`);
    } catch (error) {
      // Versions 1.34.0 to 2.0.0 sometimes hang up before they have read anything. Only then is it a TypeError.
      if (attempt === 6 || !(error instanceof TypeError)) throw error;
      await new Promise((resolve) => setTimeout(resolve, 100 * attempt));
    }
  }
}

async function approve(request: Request, stored: string | null): Promise<void> {
  try {
    say(stored ? 'The key is on its way.' : 'Your device asks you for your passkey now.', true);
    const key = stored ?? (await seedKeyFromPrf(await authenticatePasskey(getStoredCredentialId())));
    say('The key is on its way.', true);
    await answer(request, '/deliver', { xck: await encryptStr(request.publicKey, key), state: request.code });
    wave('locked', card);
    show('done');
  } catch (error) {
    console.error(error);
    const { name = '' } = error instanceof Error ? error : {};
    if (name === 'NotAllowedError') say('No passkey was used. Try it again.');
    else if (name === 'PRFNotSupported') say('This passkey can’t create a key. Try the one of your device, such as Touch ID or Windows Hello.');
    else say('The terminal can’t be reached. If your browser asks whether this page may connect to your computer, allow it. The command waits for three minutes.');
  }
}

async function start(): Promise<void> {
  const request = read(location);
  // Nobody can use this address a second time.
  history.replaceState(null, '', location.pathname);
  if (!request) return show('invalid');
  await enforceCredentialTimeout();
  const stored = await getExistingXipherSecret();
  if (!stored && getIdentity().provider !== 'passkey') return show('empty');

  const app = one<HTMLAnchorElement>('[data-app]', card);
  app.textContent = request.name;
  app.href = request.home;
  // In pieces of four, it is easier to compare. When somebody copies it, there is nothing in between.
  one('[data-code]', card).replaceChildren(
    ...(request.code.match(/.{1,4}/gs) ?? []).map((part) => {
      const group = document.createElement('span');
      group.textContent = part;
      return group;
    }),
  );
  buttons[0].addEventListener('click', () => void approve(request, stored));
  buttons[1].addEventListener('click', async () => {
    say('', true);
    // The command may have given up in the meantime. That changes nothing.
    await answer(request, '/cancel', { state: request.code }).catch(() => undefined);
    show('declined');
  });
  show('ask');
}

void start();
