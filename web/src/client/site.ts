/* What all pages have in common. */
import { copy } from './copy.ts';
import { all, one, replay, slide } from './dom.ts';
import { scramble } from './scramble.ts';
import { followPointer } from './spot.ts';
import { setUpTabs } from './tabs.ts';
import { switchTheme } from './theme.ts';

/*
 * The second half of a double click belongs to what was there before. It must not press anything in a dialog that has
 * just come up, or on the page behind one that is gone.
 */
let clicked: Element | null = null;
document.addEventListener(
  'click',
  (event) => {
    const place = (event.target as Element).closest('.sheet-page, dialog');
    if (event.detail > 1 && place !== clicked) {
      event.preventDefault();
      event.stopImmediatePropagation();
    } else clicked = place;
  },
  true,
);

/* Letters behind the page. Those further down only start when somebody comes close to them. */
for (const canvas of all<HTMLCanvasElement>('[data-stream]')) {
  const near = new IntersectionObserver(
    (entries) => {
      if (!entries.at(-1)?.isIntersecting) return;
      near.disconnect();
      void import('./stream.ts').then(({ stream }) => stream(canvas));
    },
    { rootMargin: '50% 0px' },
  );
  near.observe(canvas);
}
setUpTabs();
followPointer();

const docs = document.querySelector<HTMLElement>('.docs-body');
if (docs) void import('./contents.ts').then(({ contents }) => contents(docs));

const scene = document.querySelector<HTMLElement>('[data-sign-in]');
if (scene) void import('./xkms.ts').then(({ tell }) => tell(scene));

const figures = all('[data-figure]');
if (figures.length) void import('./figures.ts').then(({ bringToLife }) => bringToLife(figures));

/* Rows with a marker. It moves along when the row gets another size, or when the font arrives. */
const resized = new ResizeObserver((entries) => {
  for (const { target } of entries) slide(target as HTMLElement);
});
for (const row of all('[data-slide]')) resized.observe(row);
void document.fonts.ready.then(() => all('[data-slide]').forEach((row) => slide(row)));

/* In the header, the marker goes along with the pointer, and then back to the page that is open. */
for (const row of all('.top [data-slide]')) {
  row.addEventListener('pointerover', ({ target }) => {
    const link = (target as Element).closest('a');
    if (link) slide(row, link);
  });
  row.addEventListener('pointerleave', () => slide(row));
}

/* The two halves of the logo part for a moment when something passes through it. */
document.addEventListener('xipher-wave', () => all('[data-emblem]').forEach((emblem) => replay(emblem, 'pulse')));

for (const element of all('[data-reveal]')) setTimeout(() => scramble(element, element.dataset.reveal!, 1500), 700);

const openSearch = async (address: string): Promise<void> => (await import('./search.ts')).openSearch(address);

document.addEventListener('click', ({ target }) => {
  const button = (target as Element).closest<HTMLElement>('button');
  if (!button) return;
  if (button.matches('.code > .copy')) void copy(button, one('code', button.parentElement!).textContent ?? '');
  if (button.dataset.copy) void copy(button, button.dataset.copy);
  if (button.dataset.search) void openSearch(button.dataset.search);
  if ('themeSwitch' in button.dataset) switchTheme(button);
});

document.addEventListener('keydown', (event) => {
  const start = document.querySelector<HTMLElement>('[data-search]');
  if (!start || document.querySelector('dialog[open]')) return;
  const isTyping = (event.target as Element).matches('input, select, textarea');
  if ((event.key === '/' && !isTyping && !event.ctrlKey && !event.metaKey) || (event.key === 'k' && (event.ctrlKey || event.metaKey))) {
    event.preventDefault();
    void openSearch(start.dataset.search!);
  }
});
