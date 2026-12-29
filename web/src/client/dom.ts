export const all = <T extends HTMLElement = HTMLElement>(selector: string, inside: ParentNode = document): T[] => [...inside.querySelectorAll<T>(selector)];

export const one = <T extends HTMLElement = HTMLElement>(selector: string, inside: ParentNode = document): T => {
  const element = inside.querySelector<T>(selector);
  if (!element) throw new Error(`There is no ${selector}`);
  return element;
};

/** True if somebody prefers a page that keeps still. */
export const calm = matchMedia('(prefers-reduced-motion: reduce)');

/** Plays an animation of the style sheet again. */
export function replay(element: Element, name: string): void {
  element.classList.remove(name);
  void (element as HTMLElement).offsetWidth;
  element.classList.add(name);
}

/** What a wave of light leaves behind in the stream of letters: ciphertext, or something readable. */
export type WaveKind = 'locked' | 'open';

/** Sends a wave through the letters behind the page, from the middle of an element. */
export function wave(kind: WaveKind, from: Element): void {
  const { left, top, width, height } = from.getBoundingClientRect();
  document.dispatchEvent(new CustomEvent('xipher-wave', { detail: { x: left + width / 2, y: top + height / 2, kind } }));
}

/** Runs something once for each frame at most, however often it is asked for. */
export function eachFrame(draw: () => void): () => void {
  let waiting = false;
  return () => {
    if (waiting) return;
    waiting = true;
    requestAnimationFrame(() => {
      waiting = false;
      draw();
    });
  };
}

/** Says when an element comes into view, and when it leaves. */
export const watchView = (element: Element, changed: (visible: boolean) => void, rootMargin = '0px'): void =>
  new IntersectionObserver((entries) => changed(entries.at(-1)?.isIntersecting ?? false), { rootMargin }).observe(element);

/** Tells once that an element has come into view. */
export function onceSeen(element: Element, run: () => void, rootMargin = '0px 0px -14% 0px'): void {
  const observer = new IntersectionObserver(
    (entries) => {
      if (!entries.at(-1)?.isIntersecting) return;
      observer.disconnect();
      run();
    },
    { rootMargin },
  );
  observer.observe(element);
}

/** Lets the marker of a row slide to what is chosen in it. The first time, it is simply there. */
export function slide(row: HTMLElement, chosen = row.querySelector<HTMLElement>(':is([aria-current], [aria-selected=true])')): void {
  const appears = chosen && row.style.getPropertyValue('--on') !== '1';
  row.classList.toggle('still', Boolean(appears));
  if (chosen) {
    row.style.setProperty('--x', `${chosen.offsetLeft}px`);
    row.style.setProperty('--w', `${chosen.offsetWidth}px`);
  }
  if (appears) void row.offsetWidth;
  row.classList.remove('still');
  row.style.setProperty('--on', chosen ? '1' : '0');
}

/** Scrolls a row sideways, so that an item is in its middle. The page itself stays where it is. */
export function center(row: HTMLElement, item: HTMLElement): void {
  if (row.scrollWidth > row.clientWidth) row.scrollTo({ left: item.offsetLeft - (row.clientWidth - item.offsetWidth) / 2, behavior: calm.matches ? 'instant' : 'smooth' });
}

/** Changes what is in a box, and lets the box glide to its new height. */
export function glide(box: HTMLElement, change: () => void, duration = 420): void {
  const before = box.offsetHeight;
  change();
  if (calm.matches || !before) return;
  for (const animation of box.getAnimations()) if (animation.id === 'glide') animation.cancel();
  const after = box.offsetHeight;
  if (Math.abs(after - before) < 2) return;
  const animation = box.animate([{ height: `${before}px`, overflow: 'clip' }, { height: `${after}px`, overflow: 'clip' }], { duration, easing: 'cubic-bezier(0.2, 0.75, 0.2, 1)' });
  animation.id = 'glide';
}
