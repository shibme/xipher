import './engine.ts';
import '../src/client/site.ts';
import { all, calm, glide, one, watchView } from '../src/client/dom.ts';
import { choose, walk } from '../src/client/tabs.ts';
import { DOMAIN, isLoopbackHost, readAddress, SCHEME } from './address.ts';
import { obeyHidden } from './dialogs.ts';
import { ready } from './engine.ts';
import { refreshIdentity } from './identity.ts';
import { openProfile } from './keys.ts';
import { redirectWithCancel } from './leave.ts';
import { workOffline } from './offline.ts';
import { renderReceive } from './receive.ts';
import { showToast } from './toast.ts';
import { fill, isBusy, run, setReceiver, startOver, takePending } from './work.ts';

const root = document.documentElement;

/* What the older scripts expect to find on the page */
Object.assign(globalThis, {
  showToast,
  refreshIdentity,
  redirectWithCancel,
  isLoopbackHost,
  DOMAIN_REGEX: DOMAIN,
  SCHEME_REGEX: SCHEME,
  hidePreloader: () => undefined,
  syncBodyScrollLock: () => document.body.classList.remove('no-scroll'),
  copyToClipboard: (text: string, button?: HTMLElement) =>
    navigator.clipboard.writeText(text).then(
      () => (button ? button.classList.add('done') : showToast('Copied.', 'success')),
      () => showToast('Your browser doesn’t allow that. Copy it yourself.', 'error'),
    ),
});
const consent = one<HTMLDialogElement>('#provider-modal');
consent.hidden = false;
obeyHidden(consent, one('#provider-modal-close'));

/* The two sides of the tool */
const tabs = all('.tool-tabs [role=tab]');
const panels = one('.panels');
function open(name: 'receive' | 'work', focus = false): void {
  const tab = one(`#tab-${name}`);
  choose(tab, focus);
  glide(panels, () => (panels.dataset.side = name));
  for (const panel of all('.panel', panels)) panel.inert = panel.id !== name;
}
one('.tool-tabs').addEventListener('click', ({ target }) => {
  const tab = (target as Element).closest('[role=tab]');
  if (tab) open(tab.id === 'tab-work' ? 'work' : 'receive');
});
one('.tool-tabs').addEventListener('keydown', (event) => {
  const next = walk(event, tabs);
  if (next) open(next.id === 'tab-work' ? 'work' : 'receive', true);
});
document.addEventListener('xipher-work', () => open('work'));
one('[data-do=profile]').addEventListener('click', () => void openProfile());

/* The header gets a color of its own as soon as the app is behind it. */
watchView(one('.hero'), (isVisible) => root.classList.toggle('past-hero', !isVisible), '-64px 0px 0px 0px');

/* Whoever opens the link of somebody else never gets to see the story, so it only loads for the others. */
const story = one('[data-story]');
const near = new IntersectionObserver(
  (entries) => {
    if (!entries.at(-1)?.isIntersecting) return;
    near.disconnect();
    void import('./story.ts').then(({ tell }) => tell(story));
  },
  { rootMargin: '100% 0px' },
);
near.observe(story);

const PROBLEMS: Record<string, string> = {
  network: 'The address with the public key can’t be reached. Its server has to use https and allow other websites to read the key (CORS).',
  status: 'There is no public key at this address. Is it spelled correctly?',
  badkey: 'What is at this address is not a public key.',
  toolarge: 'What is at this address is too large for a public key.',
  timeout: 'The server with the public key takes too long to answer.',
  invalid: 'This is not an address where a public key could be.',
};

const address = readAddress(location);
const pending = address.view === 'self' ? takePending() : null;

/** The address goes back to its clean form, so that a reload starts from the beginning. */
document.addEventListener('xipher-over', () => {
  if (root.dataset.view !== 'open') return;
  history.replaceState(null, '', location.pathname);
  root.dataset.view = 'self';
  open('work');
});

function showView(): void {
  if (address.view === 'send') {
    const { key, name } = address;
    setReceiver(key, name);
    const title = one('.hero-words[data-view=send] h1');
    if (name) one('[data-receiver]', title).textContent = name;
    else title.textContent = 'Write a secret';
    document.title = `${name ? `Write to ${name}` : 'Write a secret'} · Xipher`;
    open('work');
  } else if (address.view === 'open' || pending) {
    root.dataset.view = 'open';
    fill(address.view === 'open' ? address.ciphertext : pending!);
    document.title = 'A secret for you · Xipher';
    open('work');
  } else {
    root.dataset.view = 'self';
    open('receive');
    if (address.view === 'self' && address.problem) {
      showToast(PROBLEMS[address.problem] ?? 'There is no public key at this address.', 'error', 9000);
      history.replaceState(null, '', location.pathname);
    }
  }
}

/** A provider has to send a key again if it was only meant for one visit, or if its time is over. */
async function providerToReturnTo(): Promise<string | null> {
  if (await hasXipherSession()) return null;
  const { managed, provider } = getIdentity();
  return managed && provider !== 'passkey' ? provider : getLastProviderUrl();
}

async function start(): Promise<void> {
  const ended = await enforceCredentialTimeout();
  if (ended === 'expired') showToast('The time of your key is over, so it is gone from this browser.', 'info');
  if (ended === 'suspicious') showToast('Something has changed the key in this browser, so it was removed.', 'error');
  await renderReceive();
  showView();

  // Somebody comes back from a provider with a key, or a link sends them to one.
  const outcome = await handleProviderFlow();
  if (outcome === 'redirecting') return;
  if (address.view !== 'send' && outcome !== 'return-failed') {
    const provider = await providerToReturnTo();
    if (provider) {
      clearLastProviderUrl();
      document.dispatchEvent(new Event('xipher-away'));
      if ((await initiateProviderFlow(provider, false, true, provider)) === 'redirecting') return;
      takePending();
    }
  }
  if (root.dataset.view === 'open') await run(true);
}

/* A new link in the address bar of a page that is already open */
addEventListener('hashchange', () => {
  const isNew = !isBusy() && JSON.stringify(readAddress(location)) !== JSON.stringify(address);
  if (!isNew && !/^#(xck|xe)=/.test(location.hash)) return;
  root.classList.add('leaving');
  setTimeout(() => location.reload(), calm.matches ? 0 : 170);
});

ready.catch(() => showToast('Xipher can’t start in this browser. It needs WebAssembly, which some browsers turn off in a protected mode.', 'error', 60_000));
if (address.view !== 'resolve') void start();
workOffline();
export { startOver };
