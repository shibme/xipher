import { copy } from '../src/client/copy.ts';
import { all, calm, glide, one, replay } from '../src/client/dom.ts';
import { scramble, settle } from '../src/client/scramble.ts';
import { iconMarkup } from '../src/client/symbols.ts';
import { closeDialog, onLeave, openDialog } from './dialogs.ts';
import { initials, isGroup, keyState, kindOfKey, ownerName, providerHost, refreshIdentity } from './identity.ts';
import { findProblem, type Problem } from './password.ts';
import { showToast } from './toast.ts';

type PageName = 'profile' | 'choose' | 'passkey' | 'password' | 'secret';
/** What somebody needs the key for. */
export type Why = 'link' | 'encrypt' | 'decrypt' | 'change';

const TITLES: Record<PageName, string> = { profile: 'Your key', choose: 'Choose a key', passkey: 'Passkey', password: 'Password', secret: 'Secret key' };
const REASONS: Record<Why, string> = {
  link: 'Your link is made from it, and it opens whatever others encrypt for you.',
  encrypt: 'You need the same key again to read what you encrypt with it.',
  decrypt: 'To read this, you need the key that it was encrypted for.',
  change: 'With another key, you also get another link.',
};

const dialog = one<HTMLDialogElement>('#keys');
const title = one('#keys-title');
const pages = new Map(all('.sheet-page', dialog).map((page) => [page.dataset.page as PageName, page]));
const page = (name: PageName): HTMLElement => pages.get(name)!;
const field = <T extends HTMLElement = HTMLInputElement>(selector: string): T => one<T>(selector, dialog);

let trail: PageName[] = [];
let why: Why = 'link';
/** Waits for the end of the dialog: true if there is a key now. */
let finish: ((hasKey: boolean) => void) | undefined;

/* Ways through the dialog */

function show(name: PageName, direction: number): void {
  glide(one('.sheet-pages', dialog), () => {
    for (const [other, element] of pages) element.hidden = other !== name;
  });
  title.textContent = TITLES[name];
  one('[data-do=keys-back]', dialog).hidden = trail.length < 2;
  if (direction && !calm.matches) page(name).animate([{ opacity: 0, translate: `${direction * 34}px 0` }, {}], { duration: 380, easing: 'cubic-bezier(0.2, 0.75, 0.2, 1)' });
}

function focusFirst(): void {
  const name = trail.at(-1)!;
  const first = all(name === 'profile' ? '[data-go=choose]' : 'input:not([type=radio], [readonly]), .choice, [data-do=passkey-unlock]', page(name)).find((element) => element.checkVisibility());
  // On a phone, the keyboard would cover half of the dialog before anybody has read it.
  if (first && !(first.matches('input') && matchMedia('(pointer: coarse)').matches)) first.focus({ preventScroll: true });
}

async function go(name: PageName): Promise<void> {
  await prepare[name]();
  trail.push(name);
  show(name, trail.length > 1 ? 1 : 0);
  focusFirst();
}

function back(): void {
  trail.pop();
  show(trail.at(-1)!, -1);
  focusFirst();
}

/** Nothing of what was typed stays in the page. */
const emptyForms = (): void => all<HTMLFormElement>('form', dialog).forEach((form) => form.reset());

/** Opens the dialog. Returns true as soon as there is a key, or false if somebody closes it without one. */
async function open(start: PageName[], reason: Why, whenOpen?: () => void): Promise<boolean> {
  finish?.(false);
  emptyForms();
  why = reason;
  trail = start.slice(0, -1);
  for (const name of start) await prepare[name]();
  trail.push(start.at(-1)!);
  show(start.at(-1)!, 0);
  openDialog(dialog);
  focusFirst();
  whenOpen?.();
  return new Promise((resolve) => (finish = resolve));
}

function close(hasKey = false): void {
  finish?.(hasKey);
  finish = undefined;
  closeDialog(dialog, emptyForms);
}

export const openProfile = (): Promise<boolean> => open(['profile'], 'change');
export const chooseKey = (reason: Why): Promise<boolean> => open(['choose'], reason);

/** A new key is there. */
async function installed(text: string): Promise<void> {
  await refreshIdentity();
  close(true);
  showToast(text, 'success');
}

/**
 * Makes sure that there is a key. A passkey only has to be unlocked, and otherwise the dialog asks for one. Returns
 * false if there is still none, because nobody wanted to choose one.
 */
export async function ensureKey(reason: Why, isQuiet = false): Promise<boolean> {
  const state = await keyState();
  if (state === 'ready') return true;
  if (state === 'none') return !isQuiet && chooseKey(reason);
  try {
    await unlockWithPasskey(getStoredPasskey());
    await refreshIdentity();
    return true;
  } catch (error) {
    if (isQuiet) return false;
    return open(['choose', 'passkey'], reason, () => explain(error, 'use'));
  }
}

/* What each page needs before it shows */

const warnBeforeReplacing = async (name: PageName): Promise<void> => {
  one('[data-replaces]', page(name)).hidden = (await keyState()) === 'none';
};

const prepare: Record<PageName, () => Promise<void> | void> = {
  profile: showProfile,
  choose() {
    one('[data-why]', dialog).textContent = REASONS[why];
  },
  async passkey() {
    const isPossible = await isPlatformAuthenticatorAvailable();
    one('[data-form=passkey]', dialog).hidden = !isPossible;
    one('[data-passkey-missing]', dialog).hidden = isPossible;
    one('[data-passkey-status]', dialog).hidden = true;
    offerPasskey((await keyState()) === 'locked');
    const { name, nameLocked } = getIdentity();
    field('#passkey-name').value = nameLocked ? '' : name;
    await warnBeforeReplacing('passkey');
  },
  async password() {
    warnAbout('');
    revealPassword(false);
    await warnBeforeReplacing('password');
  },
  async secret() {
    complain('secret', '');
    one('[data-do=copy-secret]', dialog).hidden = true;
    await warnBeforeReplacing('secret');
  },
};

/* Passkeys */

/** Whoever has a passkey here wants to unlock it. Everybody else creates one, or uses one from another browser. */
function offerPasskey(isKnown: boolean): void {
  for (const part of all('[data-passkey-new]', dialog)) part.hidden = isKnown;
  one('[data-passkey-known]', dialog).hidden = !isKnown;
}

/** What to do now that somebody has closed the prompt of the browser. */
function afterDismissal(act: 'create' | 'use'): string {
  if (act === 'create') return 'No passkey was created.';
  if (!one('[data-passkey-known]', dialog).hidden) return 'No passkey was used. Try it again, or take another one.';
  // A Mac without Touch ID has to ask for its password. From the list of passkeys in Safari, macOS fails to do that, and
  // nothing happens. Whoever creates another passkey then gets another key.
  const isSafariOnMac = navigator.vendor.startsWith('Apple') && !navigator.maxTouchPoints;
  if (isSafariOnMac) return 'No passkey was used. If Safari did nothing after you chose one, try it in Chrome. If you don’t have one yet, create it.';
  return 'No passkey was used. If you don’t have one for this site yet, create it.';
}

function explain(error: unknown, act: 'create' | 'use'): void {
  const { name = '', message = '' } = error instanceof Error ? error : {};
  const status = one('[data-passkey-status]', dialog);
  const isDismissed = name === 'NotAllowedError' || /cancelled/.test(message);
  status.textContent =
    name === 'PRFNotSupported'
      ? 'This passkey can’t create a key. Use the one of your device, such as Touch ID or Windows Hello, or update your password manager.'
      : isDismissed
        ? afterDismissal(act)
        : 'That didn’t work. Try it again, or take another kind of key.';
  status.classList.toggle('amber', !isDismissed);
  status.hidden = false;
  if (!isDismissed) console.error(error);
}

/** The browser only shows its prompt right after a click, so nothing may come before it. */
async function withPasskey(act: 'create' | 'use', run: () => Promise<unknown>): Promise<void> {
  const buttons = all<HTMLButtonElement>('.button', page('passkey'));
  const status = one('[data-passkey-status]', dialog);
  const prompt = run();
  for (const button of buttons) button.disabled = true;
  status.textContent = act === 'create' ? 'Your device asks you now. Some password managers ask twice.' : 'Your device asks you now.';
  status.classList.remove('amber');
  status.hidden = false;
  try {
    await prompt;
    await installed(act === 'create' ? 'Your passkey is ready. It is your key from now on.' : 'Your passkey is unlocked.');
  } catch (error) {
    explain(error, act);
  } finally {
    for (const button of buttons) button.disabled = false;
  }
}

/* Passwords and secret keys */

function revealPassword(isShown: boolean): void {
  const button = one('[data-do=reveal]', dialog);
  field('#password').type = isShown ? 'text' : 'password';
  button.setAttribute('aria-pressed', String(isShown));
  button.ariaLabel = isShown ? 'Hide the password' : 'Show the password';
}

function complain(form: 'password' | 'secret', text: string): void {
  const problem = one('.problem', page(form));
  problem.textContent = text;
  if (text) replay(one('.sheet-foot', page(form)), 'shaken');
}

const PROBLEMS: Record<Problem, string> = {
  short: 'It is better to take at least 15 characters, or 10 with a capital letter, a small letter, a number and something else.',
  few: 'This is easy to guess, because it has fewer than 5 different characters.',
  numbers: 'This is easy to guess, because it only has numbers and signs.',
  common: 'This is easy to guess, because it only has common words or rows of the keyboard.',
};
/** Somebody has seen what is wrong with this password. If they still want it, they may have messages for it. */
let doubtful = '';
function warnAbout(password: string, problem?: Problem): void {
  doubtful = password;
  one('[type=submit] span', page('password')).textContent = problem ? 'Use it anyway' : 'Use this password';
  complain('password', problem ? `${PROBLEMS[problem]} Only use it if you already have messages for it.` : '');
}

async function save(form: 'password' | 'secret'): Promise<void> {
  const value = field(form === 'password' ? '#password' : '#secret').value.trim();
  const isKey = value.startsWith('XSK_');
  if (form === 'secret' && !isKey) return complain(form, 'A secret key starts with XSK_.');
  if (!isKey && value.length < 8) return complain(form, 'Take at least 8 characters.');
  const problem = isKey || value === doubtful ? undefined : findProblem(value);
  if (problem && (await getExistingXipherSecret()) !== value) return warnAbout(value, problem);
  const button = one<HTMLButtonElement>('[type=submit]', page(form));
  const label = one('span', button);
  const words = label.textContent;
  button.disabled = true;
  try {
    if (isKey && !(await isValidSecretKey(value))) return complain(form, 'This is not a complete secret key.');
    const time = Number(field(`[name=${form}-time]:checked`).value);
    const isSame = (await getExistingXipherSecret()) === value;
    await setXipherSecret(value, time);
    // The same key again only gets another time. What a provider has decided stays.
    if (isSame && !getIdentity().managed) await buryXipherSecret(value, time);
    localStorage.setItem('xipherSecretKind', isKey ? 'key' : 'password');
    // With a password, this takes a moment. Afterwards, the link is there as soon as the dialog is gone.
    label.textContent = 'Making your key';
    button.classList.add('busy');
    await getPublicKey().catch(() => undefined);
    await installed(isSame ? 'Your key has a new time.' : 'Your key is set.');
  } catch (error) {
    console.error(error);
    complain(form, 'That didn’t work. Reload the page and try it again.');
  } finally {
    button.disabled = false;
    // While the dialog fades out, it stays as it is.
    setTimeout(() => {
      label.textContent = words;
      button.classList.remove('busy');
    }, 200);
  }
}

async function createSecret(): Promise<void> {
  const input = field('#secret');
  try {
    const secret = await genXipherSecretKey();
    input.value = secret;
    // The real key is there at once. What moves is only the picture of it.
    const letters = document.createElement('span');
    letters.className = 'field-letters';
    input.after(letters);
    settle(letters, '');
    scramble(letters, secret.slice(0, 60), 700);
    setTimeout(() => letters.remove(), calm.matches ? 0 : 760);
    one('[data-do=copy-secret]', dialog).hidden = false;
    one('[data-secret-hint]', dialog).textContent = 'Keep a copy in a safe place, such as your password manager. You need it for other browsers, and when the time is over.';
    complain('secret', '');
  } catch (error) {
    console.error(error);
    complain('secret', 'That didn’t work. Reload the page and try it again.');
  }
}

/* Credential providers */

function providerProblem(value: string): string {
  const { error } = normalizeProviderUrl(value);
  if (!error) return '';
  return error === 'insecure' ? 'The address has to start with https.' : 'This is not the address of a provider.';
}

async function chooseProvider(): Promise<void> {
  let address = configuredSameOriginProviderUrl();
  if (!address) {
    const { confirmed, checked, value } = await askProviderConsent({
      title: 'Credential provider',
      message: 'You sign in there and come back with your key. Only choose one that you trust, because it can read everything that is encrypted for you.',
      confirmLabel: 'Continue',
      input: {
        label: 'Address',
        placeholder: 'sso.example.com',
        requiredMessage: 'Your organization can tell you the address.',
        validate: providerProblem,
      },
      toggle: {
        label: 'Don’t ask again for this provider',
        note: 'Links that lead to it then take you there directly.',
        checked: false,
      },
    });
    address = confirmed ? normalizeProviderUrl(value ?? '').url ?? null : null;
    if (!address) return;
    if (checked && !isSameOriginProvider(address)) addTrustedProviderHost(new URL(address).host);
  }
  document.dispatchEvent(new Event('xipher-away'));
  await initiateProviderFlow(address, false, false, null, true);
}

/* The profile */

const TIMES: [milliseconds: number, label: string][] = [
  [900_000, '15 minutes'],
  [3_600_000, '1 hour'],
  [14_400_000, '4 hours'],
  [86_400_000, '1 day'],
  [259_200_000, '3 days'],
  [604_800_000, '7 days'],
];

/** A time in words, such as "1 day, 6 hours". */
function inWords(milliseconds: number): string {
  const minutes = Math.max(1, Math.round(milliseconds / 60_000));
  const parts = [[Math.floor(minutes / 1440), 'day'], [Math.floor((minutes % 1440) / 60), 'hour'], [minutes % 60, 'minute']] as const;
  return parts.flatMap(([count, unit]) => (count ? [`${count} ${unit}${count === 1 ? '' : 's'}`] : [])).join(', ');
}

async function showProfile(): Promise<void> {
  const identity = getIdentity();
  const name = field('#my-name');
  name.value = ownerName(identity);
  name.readOnly = identity.nameLocked;
  name.placeholder = identity.nameLocked ? 'No name' : 'Add your name';
  one('.person-edit', dialog).hidden = identity.nameLocked;
  one('[data-name-hint]', dialog).textContent = identity.nameLocked ? `The name comes from ${providerHost(identity.provider)}. Whoever opens your link sees it.` : 'Whoever opens your link sees this name. It is part of the link.';
  const id = one('[data-my-id]', dialog);
  id.hidden = !identity.id;
  id.textContent = isGroup(identity) ? 'Everybody in this group has this key.' : identity.id ? `${{ user: 'User', service: 'Service' }[identity.id.type] ?? 'ID'}: ${identity.id.value}` : '';
  one('[data-my-kind]', dialog).textContent = kindOfKey(identity);
  paintBadges();

  const time = await getCredentialTimeout();
  const row = one('[data-my-time]', dialog);
  row.hidden = !time || identity.provider === 'passkey';
  if (!time) return;
  const shorter = TIMES.filter(([milliseconds]) => milliseconds < time);
  one('#my-time', dialog).replaceChildren(...[...shorter, [time, inWords(time)] as const].map(([milliseconds, label]) => new Option(label, String(milliseconds), milliseconds === time, milliseconds === time)));
}

/** The letters of the name, wherever they stand for the person. */
export function paintBadges(): void {
  const letters = isGroup() ? '' : initials(getIdentity().name);
  for (const badge of all('[data-badge]')) {
    if (letters) badge.textContent = letters;
    else badge.innerHTML = iconMarkup(isGroup() ? 'people' : 'person');
  }
}

async function saveName(): Promise<void> {
  const input = field('#my-name');
  if (input.value.trim() === getIdentity().name || !setSelfName(input.value)) return;
  input.value = getIdentity().name;
  paintBadges();
  await refreshIdentity();
  showToast(getIdentity().name ? 'Your link shows this name now.' : 'Your link has no name now.', 'success');
}

/* What happens when somebody presses something */

const ACTS: Record<string, (button: HTMLElement) => unknown> = {
  'keys-close': () => close(),
  'keys-back': back,
  'passkey-use': () => withPasskey('use', () => unlockWithPasskey(null)),
  'passkey-unlock': () => withPasskey('use', () => unlockWithPasskey(getStoredPasskey())),
  'passkey-new'() {
    glide(one('.sheet-pages', dialog), () => offerPasskey(false));
    one('[data-passkey-status]', dialog).hidden = true;
    field('#passkey-name').focus({ preventScroll: true });
  },
  'create-secret': createSecret,
  'copy-secret': (button) => copy(button, field('#secret').value),
  reveal: () => revealPassword(field('#password').type === 'password'),
};

dialog.addEventListener('click', ({ target }) => {
  const button = (target as Element).closest<HTMLElement>('button');
  if (button?.dataset.do) ACTS[button.dataset.do]?.(button);
  if (button?.dataset.go === 'provider') void chooseProvider();
  else if (button?.dataset.go) void go(button.dataset.go as PageName);
});
dialog.addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.target as HTMLFormElement;
  if (form.dataset.form === 'passkey') void withPasskey('create', () => setupPasskey(field('#passkey-name').value.trim() || null));
  else if (form.dataset.form) void save(form.dataset.form as 'password' | 'secret');
  else field('#my-name').blur();
});
field('#password').addEventListener('input', () => {
  if (doubtful) warnAbout('');
});
field('#my-name').addEventListener('change', () => void saveName());
field('#my-time').addEventListener('change', async ({ target }) => {
  const isDone = await setCredentialTimeout(Number((target as HTMLSelectElement).value));
  await showProfile();
  showToast(isDone ? 'The browser keeps your key for this long.' : 'To keep the key longer, set it again.', isDone ? 'success' : 'info');
});
onLeave(dialog, () => close());
