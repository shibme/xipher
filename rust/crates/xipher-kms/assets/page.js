/* What all pages of XKMS have in common. XKMS is what the server says to the page. */
const one = (selector) => document.querySelector(selector);

/** Makes an element. Text always stays text, whoever has written it. */
function make(name, className, ...content) {
  const element = document.createElement(name);
  if (className) element.className = className;
  element.append(...content);
  return element;
}

/** The icons are at the start of the page. */
function icon(name) {
  const [svg, use] = ['svg', 'use'].map((tag) => document.createElementNS('http://www.w3.org/2000/svg', tag));
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  use.setAttribute('href', `#${name}`);
  svg.append(use);
  return svg;
}

/** What somebody has chosen the last time. It stays on this device for 90 days. */
const memory = (name) => ({
  read: () => decodeURIComponent(document.cookie.match(`(?:^|; *)${name}=([^;]*)`)?.[1] ?? ''),
  write: (value) => void (document.cookie = `${name}=${encodeURIComponent(value)};path=/;max-age=${60 * 60 * 24 * 90};SameSite=Lax`),
  clear: () => void (document.cookie = `${name}=;path=/;max-age=0;SameSite=Lax`),
});

let gliding;

/** Changes what is on the card. The card glides to its new size, unless nobody has seen it yet. */
function change(update) {
  const card = one('.card');
  const before = card.offsetHeight;
  gliding?.cancel();
  update();
  const after = card.offsetHeight;
  if (before === after || document.readyState === 'loading' || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  gliding = card.animate({ height: [`${before}px`, `${after}px`], overflow: ['clip', 'clip'] }, { duration: 420, easing: 'cubic-bezier(0.2, 0.75, 0.2, 1)' });
}

let countdown = 0;

/**
 * Says where the page is going. With seconds, it waits that long, and somebody can still change their mind.
 * The name stands out in the text.
 */
function wait([text, name], { seconds = 0, go = () => {}, back, backLabel = 'Cancel' } = {}) {
  const [box, actions, title] = [one('.wait'), one('.wait .actions'), one('.wait h1')];
  const start = (isCounting) => {
    clearTimeout(countdown);
    box.classList.toggle('counting', isCounting);
    actions.hidden = !isCounting;
  };
  const leave = () => {
    change(() => start(false));
    go();
  };
  change(() => {
    one('.step').hidden = true;
    box.hidden = false;
    title.replaceChildren(text, make('strong', '', name));
    box.style.setProperty('--seconds', `${seconds}s`);
    one('[data-do=back]').textContent = backLabel;
    start(seconds > 0);
  });
  title.focus();
  if (!seconds) return void go();
  one('[data-do=now]').onclick = leave;
  one('[data-do=back]').onclick = () => {
    start(false);
    show();
    back?.();
  };
  countdown = setTimeout(leave, seconds * 1000);
}

/** Shows the page itself again. */
function show() {
  change(() => {
    one('.wait').hidden = true;
    one('.step').hidden = false;
  });
}

function say(text, isBad = true) {
  const message = one('.message');
  change(() => {
    message.textContent = text;
    message.classList.toggle('bad', isBad);
  });
}

// Readable on the left, and ciphertext on the right
const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const NOTES = ['the code for the door is 4711', 'db password: tiger-moon-42', 'see you on friday at eight', 'api_key=9f3b7c21d04e', 'the results are in, call me', 'ssh deploy@example.com', 'wifi: correct horse battery', 'my new address is a secret', 'invoice 2207 is still open'];
const cipher = () => Array.from(crypto.getRandomValues(new Uint8Array(44)), (value) => LETTERS[value % 32]).join('');
const lines = Array.from({ length: Math.ceil(innerHeight / 38) }, (_, index) => index);
one('.letters').append(make('pre', '', lines.map((index) => `${NOTES[(index * 5) % NOTES.length]}   ${NOTES[(index * 7 + 3) % NOTES.length]}`).join('\n')), make('pre', '', lines.map(cipher).join('\n')));

// Somebody who comes back with the back button gets the page, and not the wait.
addEventListener('pageshow', (event) => event.persisted && location.reload());
