import { confirmOn } from '../src/client/copy.ts';
import { calm, glide, one, watchView } from '../src/client/dom.ts';
import { randomLetter, randomLetters, scramble, settle } from '../src/client/scramble.ts';
import { keyState, ownLink } from './identity.ts';
import { ensureKey, paintBadges } from './keys.ts';
import { showToast } from './toast.ts';

const panel = one('#receive');
const box = one('[data-receive]', panel);
const input = one<HTMLInputElement>('#my-link', panel);
const letters = one('.link-letters', panel);
const quantum = one<HTMLInputElement>('#post-quantum', panel);
const me = one('.me');

/** Nobody has a link yet. Until then, letters run through its place. */
let ghost = 0;
let shown = '';
/** Counts the pictures of the link, so that only the latest one goes on. */
let picture = 0;

function haunt(isOn: boolean): void {
  clearInterval(ghost);
  ghost = 0;
  if (!isOn) return;
  settle(letters, randomLetters(80));
  if (calm.matches) return;
  ghost = window.setInterval(() => {
    const text = [...(letters.textContent ?? '')];
    for (let count = 0; count < 5; count++) text[(Math.random() * text.length) | 0] = randomLetter();
    letters.textContent = text.join('');
  }, 90);
}
watchView(box, (isVisible) => haunt(isVisible && box.dataset.receive !== 'ready'));

/** Shows the link that belongs to the key, or what is missing for it. */
async function render(): Promise<void> {
  const [state, link] = [await keyState(), await ownLink().catch(() => undefined)];
  const next = link ? 'ready' : state === 'locked' ? 'locked' : 'empty';
  if (next !== box.dataset.receive) glide(box, () => (box.dataset.receive = next));
  haunt(!link);
  input.value = link ?? '';
  input.tabIndex = link ? 0 : -1;
  if ((link ?? '') !== shown) {
    const mine = ++picture;
    letters.hidden = false;
    letters.classList.remove('settled');
    if (link) {
      // The real link is there at once. What moves is a picture of it, which takes on its color before it goes.
      const duration = calm.matches ? 0 : shown ? 500 : 1100;
      scramble(letters, link.slice(0, 140), duration);
      setTimeout(() => mine === picture && letters.classList.add('settled'), duration);
      setTimeout(() => mine === picture && (letters.hidden = true), duration && duration + 500);
    }
  }
  shown = link ?? '';
  quantum.checked = isQuantumSafe();
  const { name } = getIdentity();
  me.hidden = state === 'none';
  one('[data-me]').textContent = name || 'Your key';
  paintBadges();
}
document.addEventListener('xipher-key', () => void render());

const share = one('[data-do=share-link]', panel);
share.hidden = !navigator.share;

panel.addEventListener('click', ({ target }) => {
  const button = (target as Element).closest<HTMLElement>('button');
  if (button?.dataset.do === 'choose-key') void ensureKey('link');
  if (button?.dataset.do === 'copy-link')
    navigator.clipboard.writeText(input.value).then(
      () => confirmOn(button),
      () => {
        input.select();
        showToast('Your browser doesn’t allow that. Copy the marked link yourself.', 'error');
      },
    );
  if (button === share) navigator.share({ url: input.value }).catch(() => undefined);
  if (target === input) input.select();
});

quantum.addEventListener('change', async () => {
  const isOn = quantum.checked;
  // The link of a locked passkey can only change when somebody unlocks it.
  if (!(await ensureKey('link'))) {
    quantum.checked = !isOn;
    return;
  }
  quantum.disabled = true;
  try {
    setQuantumSafe(isOn);
    await render();
    showToast(isOn ? 'Your link is protected against quantum computers.' : 'Your link is short now, and quantum computers could break it one day.', isOn ? 'success' : 'info');
  } finally {
    quantum.disabled = false;
  }
});

export { render as renderReceive };
