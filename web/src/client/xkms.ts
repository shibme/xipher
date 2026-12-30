/* What moves on the page for organizations. Without this script, everything is there and keeps still. */
import { all, calm, one, onceSeen } from './dom.ts';
import { between, playTile, pressAll, rise, travel } from './moves.ts';
import { scramble, settle } from './scramble.ts';

/** When each thing happens on the way to a key, in milliseconds */
const TIMES = {
  steps: [0, 2300, 4700, 6200],
  typed: [250, 1050],
  signedIn: 1350,
  token: [1450, 2300],
  chosen: 2950,
  sealed: [3650, 4700],
} as const;
const END = TIMES.steps[3];

/** Somebody signs in, chooses an identity, and the app has its key. After that, everybody can choose another one. */
function signIn(scene: HTMLElement): void {
  const steps = all('.how-steps > li', scene);
  const [first, second] = all('.how-way', scene);
  const button = one('[data-press]', steps[0]);
  const dots = one('[data-dots]', scene);
  const typed = dots.textContent!;
  const inputs = all<HTMLInputElement>('input', scene);
  const links = all('[data-link]', scene);
  const known = links.map((link) => link.textContent!);
  /** The scene is always a function of the time, so it can start and stop anywhere. */
  let [time, goal, before, frame] = [-500, 0, 0, 0];
  let isThere = false;

  function show(): void {
    steps.forEach((step, index) => {
      const [start, end] = [TIMES.steps[index]!, TIMES.steps[index + 1]!];
      step.style.setProperty('--done', between(time, start, end).toFixed(4));
      step.classList.toggle('now', time >= start && time < end);
      step.classList.toggle('past', time >= end);
    });
    dots.textContent = typed.slice(0, Math.round(between(time, ...TIMES.typed) * typed.length));
    pressAll([button], [time >= TIMES.signedIn]);
    travel(first!, between(time, ...TIMES.token));
    travel(second!, between(time, ...TIMES.sealed));
    scene.classList.toggle('choosing', time < TIMES.chosen);
    if (time < TIMES.steps[2]) isThere = false;
    else if (!isThere) {
      isThere = true;
      const chosen = inputs.findIndex(({ checked }) => checked);
      scene.dataset.shown = String(chosen + 1);
      settle(links[chosen]!, '');
      scramble(links[chosen]!, known[chosen]!, 900);
    }
    scene.classList.toggle('telling', time < END);
  }

  function tick(now: number): void {
    // Whoever comes back to this page goes on where it was.
    time = Math.min(goal, time + Math.min(now - before, 100));
    before = now;
    show();
    frame = time < goal ? requestAnimationFrame(tick) : 0;
  }
  function playTo(end: number): void {
    goal = Math.max(goal, end);
    if (frame) return;
    before = performance.now();
    frame = requestAnimationFrame(tick);
  }
  /** How it ends, at once */
  function finish(): void {
    cancelAnimationFrame(frame);
    [time, goal, frame] = [END, END, 0];
    show();
    links.forEach((link, index) => settle(link, known[index]!));
  }

  for (const input of inputs) {
    input.addEventListener('change', () => {
      if (calm.matches) return finish();
      time = TIMES.sealed[0];
      playTo(END);
    });
  }
  addEventListener('beforeprint', finish);
  if (calm.matches) return finish();

  // Next to each other, they play one after the other, as soon as most of them can be seen. That is also the case on a laptop
  // without scrolling. Below each other, each of them starts when somebody sees it.
  if (matchMedia('(min-width: 1000px)').matches) onceSeen(one('.how-steps', scene), () => playTo(END), '0px 0px -200px 0px');
  else {
    steps.forEach((step, index) =>
      onceSeen(
        one('.window', step),
        () => {
          time = Math.max(time, TIMES.steps[index]!);
          playTo(TIMES.steps[index + 1]!);
        },
        '0px 0px -34% 0px',
      ),
    );
  }
}

export function tell(scene: HTMLElement): void {
  signIn(scene);
  all('[data-tile]').forEach(playTile);
  rise(all('[data-enter]'));
}
