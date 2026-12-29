import { calm } from '../src/client/dom.ts';
import { morph, rowsOf } from './morph.ts';

const DURATION = 1050;
let current = 0;

/**
 * Changes what is in a text field. The new text is there at once, so nobody ever copies half of it. What takes its time
 * is only the picture of it, which lies on top and turns one text into the other, letter by letter.
 */
export function unveil(field: HTMLTextAreaElement, veil: HTMLElement, change: () => void): Promise<void> {
  cancelAnimationFrame(current);
  if (calm.matches || document.hidden) {
    change();
    veil.hidden = true;
    return Promise.resolve();
  }
  const paper = field.parentElement!;
  field.scrollTop = 0;
  /** As many rows as fit in, before and after. */
  const measure = (): string[] => {
    const { lineHeight, paddingTop } = getComputedStyle(field);
    veil.style.width = `${field.clientWidth}px`;
    veil.className = `veil ${paper.dataset.content ?? ''}`;
    return rowsOf(veil, field.value, Math.ceil((field.clientHeight - parseFloat(paddingTop)) / parseFloat(lineHeight)));
  };
  veil.hidden = false;
  const from = measure();
  change();
  const to = measure();
  veil.className = 'veil turning';
  paper.classList.add('veiled');
  const draw = morph(veil, from, to);
  const start = performance.now();
  return new Promise((resolve) => {
    let drawn = 0;
    const frame = (now: number): void => {
      const progress = Math.min(1, (now - start) / DURATION);
      if (now - drawn > 24 || progress === 1) {
        drawn = now;
        draw(1 - (1 - progress) ** 1.6);
      }
      if (progress < 1) {
        current = requestAnimationFrame(frame);
        return;
      }
      paper.classList.remove('veiled');
      veil.hidden = true;
      veil.replaceChildren();
      resolve();
    };
    draw(0);
    current = requestAnimationFrame(frame);
  });
}

/** Takes the picture away, for example when somebody starts over. */
export function dropVeil(field: HTMLTextAreaElement, veil: HTMLElement): void {
  cancelAnimationFrame(current);
  field.parentElement!.classList.remove('veiled');
  veil.hidden = true;
  veil.replaceChildren();
}
