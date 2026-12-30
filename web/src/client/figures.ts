/* What moves in the figures. Without this script, and on paper, they show how it ends. */
import { all, calm, one, onceSeen, replay, watchView } from './dom.ts';
import { scramble, settle } from './scramble.ts';

/** Four steps from the app to the provider and back. They play once, and then everybody can choose one. */
function exchange(figure: HTMLElement): void {
  const steps = all('[data-step]', figure);
  const turns = all('[data-turn]', figure).map((element) => ({ element, before: element.dataset.turn!, after: element.textContent!, at: Number(element.closest<HTMLElement>('[data-at]')!.dataset.at) }));
  let timer = 0;

  function show(step: number): void {
    figure.dataset.now = String(step);
    for (const element of steps) element.classList.toggle('now', element.dataset.step === String(step));
    for (const element of all('[data-at]', figure)) {
      const at = Number(element.dataset.at);
      element.classList.toggle('now', at === step);
      element.classList.toggle('next', at > step);
    }
    for (const { element, before, after, at } of turns) {
      settle(element, at < step || calm.matches ? after : before);
      if (at === step) setTimeout(() => figure.dataset.now === String(step) && scramble(element, after, 800), 620);
    }
  }
  function play(step: number): void {
    show(step);
    if (step < steps.length) timer = window.setTimeout(() => play(step + 1), 2300);
  }

  for (const element of steps) {
    const number = one('.step-number', element);
    const button = document.createElement('button');
    button.type = 'button';
    button.className = number.className;
    button.textContent = number.textContent;
    button.setAttribute('aria-label', `Show step ${number.textContent}`);
    number.replaceWith(button);
    element.addEventListener('click', ({ target }) => {
      // Links work as always, and so does selecting text.
      if ((target as Element).closest('a') || String(getSelection())) return;
      clearTimeout(timer);
      show(Number(element.dataset.step));
    });
  }
  figure.classList.add('live');
  addEventListener('beforeprint', () => {
    clearTimeout(timer);
    show(steps.length + 1);
  });
  if (calm.matches) return show(steps.length);
  show(0);
  onceSeen(one('.exchange-stage', figure), () => (timer = window.setTimeout(() => play(1), 350)), '0px 0px -35% 0px');
}

const hexLetter = (): string => '0123456789abcdef '[(Math.random() * 17) | 0]!;

/** Another source every time, and what comes after it never changes. After one round, it keeps still. */
function seed(figure: HTMLElement): void {
  const sources = all<HTMLInputElement>('.seed-sources input', figure);
  const [file, memory, wires] = [one('[data-seed-file]', figure), one('[data-seed-memory]', figure), one('.wires.in', figure)];
  const value = one('b', memory);
  const known = value.textContent!;
  const drop = document.createElement('i');
  drop.className = 'seed-drop';
  figure.append(drop);
  let left = sources.length;
  let timers: number[] = [];
  const later = (delay: number, run: () => void): number => timers.push(window.setTimeout(run, delay));

  /** Lets the drop fall along the line of the source that is chosen. */
  function fall(): void {
    const now = sources.findIndex((source) => source.checked);
    const [frame, area] = [figure.getBoundingClientRect(), wires.getBoundingClientRect()];
    const [from, to] = [((now + 0.5) * area.width) / sources.length, area.width / 2];
    const frames = Array.from({ length: 17 }, (_, index) => {
      // The same curve that the line has
      const [part, rest] = [index / 16, 1 - index / 16];
      const x = from * (rest ** 3 + 3 * rest ** 2 * part) + to * (3 * rest * part ** 2 + part ** 3);
      const y = area.height * (3 * rest ** 2 * part * 0.58 + 3 * rest * part ** 2 * 0.42 + part ** 3);
      return { transform: `translate(${(area.left - frame.left + x).toFixed(1)}px, ${(area.top - frame.top + y).toFixed(1)}px) rotate(45deg)`, opacity: index % 16 ? 1 : 0 };
    });
    drop.animate(frames, { duration: 760, easing: 'cubic-bezier(0.5, 0, 0.7, 0.6)' });
  }

  /** How it ends, no matter how it has started */
  function rest(): void {
    timers.forEach(clearTimeout);
    timers = [];
    settle(value, known);
    figure.classList.remove('empty', 'filled', 'kept');
  }

  function run(): void {
    rest();
    if (calm.matches) return;
    figure.classList.add('empty');
    settle(value, known.replace(/\S/g, '·'));
    fall();
    later(720, () => {
      figure.classList.replace('empty', 'filled');
      replay(file, 'arrived');
    });
    later(1650, () => {
      figure.classList.replace('filled', 'kept');
      scramble(value, known, 700, hexLetter);
      replay(memory, 'arrived');
    });
    later(4300, () => {
      if (left <= 0) return rest();
      left--;
      sources[(sources.findIndex((source) => source.checked) + 1) % sources.length]!.checked = true;
      run();
    });
  }

  for (const source of sources) {
    source.addEventListener('change', () => {
      // Whoever has chosen one wants to look at it.
      left = 0;
      run();
    });
  }
  addEventListener('beforeprint', rest);
  let isSeen = false;
  watchView(
    figure,
    (isVisible) => {
      if (isVisible && !isSeen && left > 0) run();
      else if (!isVisible) rest();
      isSeen = isVisible;
    },
    '0px 0px -25% 0px',
  );
}

const FIGURES: Record<string, (figure: HTMLElement) => void> = { exchange, seed };

export function bringToLife(figures: HTMLElement[]): void {
  for (const figure of figures) FIGURES[figure.dataset.figure!]?.(figure);
}
