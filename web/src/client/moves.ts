/* How things move on the pages that tell a story. */
import { all, calm, onceSeen, one, replay } from './dom.ts';
import { randomLetters, scramble, settle } from './scramble.ts';

/** How far something is on its way from one value to another one: 0 before it, and 1 after it. */
export const between = (value: number, low: number, high: number): number => Math.min(1, Math.max(0, (value - low) / (high - low)));

/** Things rise to their places as they come into view. Those that come at the same time follow each other. */
export function rise(items: HTMLElement[]): void {
  if (calm.matches) return;
  const show = (item: Element, delay: number): void => {
    observer.unobserve(item);
    if (!item.classList.contains('waiting')) return;
    item.classList.remove('waiting');
    item.animate([{ opacity: 0, translate: '0 34px' }, { opacity: 1, translate: '0 0' }], { duration: 900, delay, easing: 'cubic-bezier(0.2, 0.75, 0.2, 1)', fill: 'backwards' });
  };
  const observer = new IntersectionObserver(
    (entries) => entries.filter(({ isIntersecting }) => isIntersecting).forEach(({ target }, index) => show(target, index * 85)),
    { rootMargin: '0px 0px -9% 0px' },
  );
  for (const item of items) {
    // What is already there stays there.
    if (item.getBoundingClientRect().top < innerHeight) continue;
    item.classList.add('waiting');
    observer.observe(item);
    // The Tab key only brings it to the edge of the window.
    item.addEventListener('focusin', () => show(item, 0), { once: true });
  }
}

/** Presses the buttons in a picture, or takes that back. */
export function pressAll(buttons: HTMLElement[], done: boolean[]): void {
  buttons.forEach((button, index) => {
    if (button.classList.contains('did') === done[index]) return;
    button.classList.toggle('did', done[index]);
    one('b', button).textContent = (done[index] ? button.dataset.after : button.dataset.before)!;
    if (done[index]) replay(button, 'pressed');
  });
}

/** Fills the tube between two places. What it means comes up as soon as there is something to see. */
export function travel(way: HTMLElement, part: number): void {
  way.style.setProperty('--fill', part.toFixed(4));
  way.style.setProperty('--front', part > 0 && part < 1 ? '1' : '0');
  way.style.setProperty('--seen', between(part, 0.45, 0.8).toFixed(3));
}

/** Pictures that show again what they do whenever somebody comes back to them: codes get their letters, and messages open. */
export function playTile(tile: HTMLElement): void {
  const texts = all('[data-scramble], [data-opens]', tile);
  const play = (): void => {
    replay(tile, 'play');
    texts.forEach((text, index) => {
      const { scramble: code, opens: message = '', after } = text.dataset;
      settle(text, code?.replace(/[A-Z2-7]/g, () => randomLetters(1)) ?? randomLetters(message.length));
      setTimeout(() => scramble(text, code ?? message, 800), Number(after ?? index * 160));
    });
  };
  if (calm.matches) return;
  onceSeen(tile, () => setTimeout(play, 260), '0px 0px -30% 0px');
  if (matchMedia('(hover: hover)').matches) tile.addEventListener('pointerenter', play);
}
