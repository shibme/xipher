import { calm } from './dom.ts';

/** The letters of ciphertext, keys and everything else that Xipher encodes with Base32. */
export const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export const randomLetter = (): string => LETTERS[(Math.random() * 32) | 0]!;
export const randomLetters = (length: number): string => Array.from({ length }, randomLetter).join('');

const running = new WeakMap<HTMLElement, number>();

/** Shows a text at once, also while the element still dissolves into another one. */
export function settle(element: HTMLElement, text: string): void {
  cancelAnimationFrame(running.get(element) ?? 0);
  running.delete(element);
  element.textContent = text;
}

/** Lets a text dissolve into another one, letter by letter, the way encrypted values look. */
export function scramble(element: HTMLElement, text: string, duration = 620, letter = randomLetter): void {
  const before = element.textContent ?? '';
  // Nothing moves while the page is hidden.
  if (calm.matches || document.hidden || before === text) {
    settle(element, text);
    return;
  }
  cancelAnimationFrame(running.get(element) ?? 0);
  const start = performance.now();
  let drawn = 0;
  const draw = (now: number): void => {
    const progress = Math.min(1, (now - start) / duration);
    if (now - drawn > 32 || progress === 1) {
      drawn = now;
      const settled = Math.floor(progress * text.length);
      const length = Math.round(before.length + (text.length - before.length) * progress);
      element.textContent = text.slice(0, settled) + Array.from({ length: Math.max(0, length - settled) }, letter).join('');
    }
    if (progress < 1) running.set(element, requestAnimationFrame(draw));
    else settle(element, text);
  };
  running.set(element, requestAnimationFrame(draw));
}
