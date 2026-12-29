/* What moves in the story below the app. Without this script, everything is there and keeps still. */
import { all, calm, eachFrame, one, replay, slide, watchView } from '../src/client/dom.ts';
import { randomLetters, scramble, settle } from '../src/client/scramble.ts';
import { select } from '../src/client/tabs.ts';
import { morph, rowsOf } from './morph.ts';

const EASE = 'cubic-bezier(0.2, 0.75, 0.2, 1)';

/** How far something is on its way from one value to another one: 0 before it, and 1 after it. */
const between = (value: number, low: number, high: number): number => Math.min(1, Math.max(0, (value - low) / (high - low)));

/** Tells once that an element has come into view. */
function onceSeen(element: Element, run: () => void, rootMargin = '0px 0px -14% 0px'): void {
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

/** Things rise to their places as they come into view. Those that come at the same time follow each other. */
function rise(items: HTMLElement[]): void {
  if (calm.matches) return;
  const observer = new IntersectionObserver(
    (entries) => {
      const seen = entries.filter(({ isIntersecting }) => isIntersecting);
      seen.forEach(({ target }, index) => {
        observer.unobserve(target);
        target.classList.remove('waiting');
        target.animate([{ opacity: 0, translate: '0 34px' }, { opacity: 1, translate: '0 0' }], { duration: 900, delay: index * 85, easing: EASE, fill: 'backwards' });
      });
    },
    { rootMargin: '0px 0px -9% 0px' },
  );
  for (const item of items) {
    // What is already there stays there.
    if (item.getBoundingClientRect().top < innerHeight) continue;
    item.classList.add('waiting');
    observer.observe(item);
  }
}

/** A field in a picture. Its text is typed, and it turns into another one. */
function field(element: HTMLElement, from: string, to: string, turns: 'sealed' | 'opened'): { type: (part: number) => void; turn: (part: number) => void; measure: () => number } {
  let draw: ((progress: number) => void) | undefined;
  let rows: [string[], string[]] = [[], []];
  const caret = document.createElement('span');
  caret.className = 'caret';
  const write = (text: string, isTyping: boolean): void => {
    draw = undefined;
    element.classList.remove('turning');
    element.classList.toggle('sealed', turns === 'opened');
    element.replaceChildren(text, ...(isTyping ? [caret] : []));
  };
  return {
    type: (part) => write(from.slice(0, Math.round(part * from.length)), part > 0 && part < 1),
    turn(part) {
      if (!draw) {
        element.classList.add('turning');
        element.dataset.turns = turns;
        draw = morph(element, ...rows);
      }
      draw(part);
    },
    /** Finds out where the browser breaks the lines, and returns how many there can be. */
    measure() {
      write('', false);
      rows = [rowsOf(element, from, 5), rowsOf(element, to, 5)];
      return Math.max(rows[0].length, rows[1].length);
    },
  };
}

function pressAll(buttons: HTMLElement[], done: boolean[]): void {
  buttons.forEach((button, index) => {
    if (button.classList.contains('did') === done[index]) return;
    button.classList.toggle('did', done[index]);
    one('b', button).textContent = (done[index] ? button.dataset.after : button.dataset.before)!;
    if (done[index]) replay(button, 'pressed');
  });
}

/** When each thing happens, from the start of the scene (0) to its end (1) */
const TIMES = {
  steps: [0, 0.27, 0.74, 1],
  copied: 0.05,
  first: [0.08, 0.25],
  typed: [0.27, 0.4],
  sealed: [0.45, 0.57],
  second: [0.59, 0.74],
  opened: [0.81, 0.93],
} as const;

/** A link goes out, and ciphertext comes back. On large screens, the scroll bar moves the scene. On small ones, it plays by itself. */
function tellHow(section: HTMLElement): void {
  const pin = one('.how-pin', section);
  const steps = all('.how-steps > li', section);
  const buttons = all('[data-press]', section);
  const ways = all('.how-way', section);
  const [link, writing, reading] = [one('[data-how-link]', section), one('[data-how-write]', section), one('[data-how-read]', section)];
  const [address, message, sealed] = [link.textContent!, writing.textContent!, writing.dataset.howWrite!];
  const write = field(writing, message, sealed, 'sealed');
  const read = field(reading, sealed, message, 'opened');
  /** All of the fields have room for the longest text from the start, so nothing jumps when it arrives. */
  const measure = (): void => section.style.setProperty('--rows', String(Math.max(3, rowsOf(link, address, 5).length, write.measure(), read.measure())));

  /** Where the scene is. It follows the scroll bar smoothly, however far a wheel jumps. */
  let now = 0;
  let [frame, before] = [0, 0];
  const goal = (): number => between(pin.getBoundingClientRect().top - section.getBoundingClientRect().top, 0, section.offsetHeight - pin.offsetHeight);

  function show(): void {
    section.style.setProperty('--p', now.toFixed(4));
    steps.forEach((step, index) => {
      const [start, end] = [TIMES.steps[index]!, TIMES.steps[index + 1]!];
      step.style.setProperty('--done', between(now, start, end).toFixed(4));
      step.classList.toggle('now', now >= start && (now < end || index === steps.length - 1));
      step.classList.toggle('past', now >= end);
    });
    [TIMES.first, TIMES.second].forEach(([start, end], index) => {
      const part = between(now, start, end);
      ways[index]!.style.setProperty('--fill', part.toFixed(4));
      ways[index]!.style.setProperty('--front', part > 0 && part < 1 ? '1' : '0');
      ways[index]!.style.setProperty('--seen', between(part, 0.45, 0.8).toFixed(3));
    });
    if (now < TIMES.sealed[0]) write.type(between(now, ...TIMES.typed));
    else write.turn(between(now, ...TIMES.sealed));
    if (now < TIMES.opened[0]) read.type(now >= TIMES.second[1] - 0.02 ? 1 : 0);
    else read.turn(between(now, ...TIMES.opened));
    pressAll(buttons, [now >= TIMES.copied, now >= TIMES.sealed[0] - 0.02, now >= TIMES.opened[0] - 0.015]);
  }

  function tick(time: number): void {
    const target = goal();
    now += (target - now) * (1 - Math.exp(-Math.min(time - before, 60) / 95));
    before = time;
    if (Math.abs(target - now) < 0.0006) now = target;
    show();
    frame = now === target ? 0 : requestAnimationFrame(tick);
  }
  const follow = (): void => {
    if (frame || !section.classList.contains('live')) return;
    before = performance.now();
    frame = requestAnimationFrame(tick);
  };

  /** On small screens, each window does its work as soon as somebody sees it. */
  function play(element: HTMLElement, button: HTMLElement, turn: (part: number) => void): void {
    onceSeen(
      element,
      () => {
        const start = performance.now() + 900;
        const draw = (time: number): void => {
          if (section.classList.contains('live')) return;
          const part = between(time, start, start + 1150);
          if (time >= start) turn(1 - (1 - part) ** 1.6);
          if (part < 1) requestAnimationFrame(draw);
        };
        setTimeout(() => pressAll([button], [true]), 760);
        requestAnimationFrame(draw);
      },
      '0px 0px -30% 0px',
    );
  }

  const roomy = matchMedia('(min-width: 1000px) and (min-height: 620px) and (prefers-reduced-motion: no-preference)');
  let isPlaying = false;
  function setUp(): void {
    section.classList.toggle('live', roomy.matches);
    if (calm.matches) return;
    measure();
    if (roomy.matches) {
      now = goal();
      show();
      return;
    }
    write.type(1);
    read.type(1);
    pressAll(buttons, [false, false, false]);
    for (const step of steps) step.classList.remove('now', 'past');
    if (isPlaying) return;
    isPlaying = true;
    play(writing, buttons[1]!, write.turn);
    play(reading, buttons[2]!, read.turn);
  }
  roomy.addEventListener('change', setUp);
  let width = innerWidth;
  addEventListener('resize', () => {
    // Phones change the height of the window all the time while somebody scrolls.
    if (width === innerWidth) return follow();
    width = innerWidth;
    if (!roomy.matches) return;
    measure();
    show();
  });
  void document.fonts.ready.then(setUp);
  watchView(section, (isVisible) => {
    if (isVisible) addEventListener('scroll', follow, { passive: true });
    else removeEventListener('scroll', follow);
    follow();
  });
}

/** Whatever one side encrypts, the other one decrypts. */
function pairUp(pair: HTMLElement): void {
  const messages = JSON.parse(pair.dataset.messages!) as string[];
  const [from, to] = [one('[data-side=encrypt]', pair), one('[data-side=decrypt]', pair)];
  const gate = one('[data-shuffle]', pair);
  const tabsOf = (side: HTMLElement): HTMLElement[] => all('[role=tab]', side);
  const chosen = (side: HTMLElement): number => tabsOf(side).findIndex((tab) => tab.ariaSelected === 'true');
  let timer = 0;

  function open(): void {
    const message = messages[chosen(from)]!;
    for (const text of all('[data-opened]', to)) {
      if (text.checkVisibility({ visibilityProperty: true })) {
        settle(text, randomLetters(message.length));
        scramble(text, message, 700);
      } else settle(text, message);
    }
  }
  /** Every time, the ciphertext is another one. That is the same in real life. */
  function send(): void {
    const ciphertext = `XCT_${randomLetters(82)}`;
    for (const text of all('[data-sealed], [data-tube]', pair)) scramble(text, ciphertext, 620);
    replay(one('.tube', pair), 'flash');
    setTimeout(() => replay(gate, 'pulse'), calm.matches ? 0 : 240);
    clearTimeout(timer);
    timer = window.setTimeout(open, calm.matches ? 0 : 520);
  }
  from.addEventListener('xipher-tab', send);
  to.addEventListener('xipher-tab', open);
  gate.addEventListener('click', () => {
    const other = (side: HTMLElement, not: number): number => {
      const free = tabsOf(side).flatMap((_, index) => (index === chosen(side) || index === not ? [] : [index]));
      return free[(Math.random() * free.length) | 0]!;
    };
    const next = other(from, -1);
    select(tabsOf(to)[other(to, next)]!);
    select(tabsOf(from)[next]!);
  });
  onceSeen(pair, () => setTimeout(send, 700), '0px 0px -40% 0px');
}

/** Pictures that show again what they do whenever somebody comes back to them */
function playTile(tile: HTMLElement): void {
  const texts = all('[data-scramble]', tile);
  const play = (): void => {
    replay(tile, 'play');
    texts.forEach((text, index) => {
      const final = text.dataset.scramble!;
      if (calm.matches) return;
      settle(text, final.replace(/[A-Z2-7]/g, () => randomLetters(1)));
      setTimeout(() => scramble(text, final, 800), index * 160);
    });
  };
  if (calm.matches) return;
  onceSeen(tile, () => setTimeout(play, 260), '0px 0px -30% 0px');
  if (matchMedia('(hover: hover)').matches) tile.addEventListener('pointerenter', play);
}

/** Two buttons break the two methods. The message only becomes readable if both of them are broken. */
function breakBoth(box: HTMLElement): void {
  const [state, code] = [one('[data-both-state]', box), one('[data-both-text]', box)];
  const [sealed, message] = [code.textContent!, code.dataset.bothText!];
  const buttons = all('[data-break]', box);
  for (const button of buttons) {
    button.addEventListener('click', () => {
      const isBroken = button.getAttribute('aria-pressed') !== 'true';
      button.setAttribute('aria-pressed', String(isBroken));
      one('span', button).textContent = isBroken ? 'Repair it' : 'Break it';
      box.classList.toggle(`no-${button.dataset.break}`, isBroken);
      const broken = buttons.filter((other) => other.ariaPressed === 'true').length;
      state.textContent = [state.dataset.none!, state.dataset.one!, state.dataset.all!][broken]!;
      scramble(code, broken === 2 ? message : sealed, 900);
    });
  }
}

/** Marks the part in the header that somebody is looking at. */
function spy(sections: HTMLElement[]): void {
  const row = one('.top nav[data-slide]');
  const links = new Map(sections.map((section) => [section, row.querySelector<HTMLElement>(`a[href="#${section.id}"]`)]));
  let marked: HTMLElement | null | undefined;
  const mark = eachFrame(() => {
    const line = innerHeight * 0.45;
    const now = sections.find((section) => {
      const { top, bottom } = section.getBoundingClientRect();
      return top <= line && bottom > line;
    });
    const link = now && links.get(now);
    if (link === marked) return;
    marked?.removeAttribute('aria-current');
    link?.setAttribute('aria-current', 'true');
    marked = link;
    slide(row);
  });
  addEventListener('scroll', mark, { passive: true });
  addEventListener('resize', mark);
  mark();
}

export function tell(story: HTMLElement): void {
  tellHow(one('[data-how]', story));
  pairUp(one('[data-pair]', story));
  breakBoth(one('[data-both]', story));
  all('[data-tile]', story).forEach(playTile);
  rise(all('[data-enter]', story));
  spy(all('[data-spy]', story));

  const online = one('[data-online]', story);
  const look = (): boolean => online.classList.toggle('off', !navigator.onLine);
  addEventListener('online', look);
  addEventListener('offline', look);
  look();
}
