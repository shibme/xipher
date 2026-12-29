import { randomLetter } from '../src/client/scramble.ts';

/** Letters at the edge between the two texts. They change all the time. */
const EDGE = 11;
/** Each row starts a little later than the one above it, so the edge runs across the paper at an angle. */
const SLANT = 2.4;

const part = (className: string): HTMLSpanElement => {
  const span = document.createElement('span');
  span.className = className;
  return span;
};

/**
 * Turns rows of letters into other ones, from the top left to the bottom right. Returns a function that draws any moment
 * between the start (0) and the end (1).
 */
export function morph(host: HTMLElement, from: string[], to: string[]): (progress: number) => void {
  const height = Math.max(from.length, to.length);
  const width = Math.max(1, ...from.map(({ length }) => length), ...to.map(({ length }) => length));
  const way = width + height * SLANT + EDGE;
  const rows = Array.from({ length: height }, () => [part('new'), part('edge'), part('old')] as const);
  host.replaceChildren(
    ...rows.map((parts) => {
      const row = document.createElement('div');
      row.append(...parts);
      return row;
    }),
  );
  return (progress) => {
    const front = progress * way;
    rows.forEach(([done, edge, rest], index) => {
      const [before, after] = [from[index] ?? '', to[index] ?? ''];
      const inside = (column: number): number => Math.min(width, Math.max(0, column));
      const reached = Math.floor(front - index * SLANT);
      const [start, stop] = [inside(reached - EDGE), inside(reached)];
      done.textContent = after.slice(0, start).padEnd(start);
      edge.textContent = Array.from({ length: stop - start }, (_, offset) => ((before[start + offset] ?? ' ') + (after[start + offset] ?? ' ')).trim() && randomLetter()).map((letter) => letter || ' ').join('');
      rest.textContent = before.slice(stop);
    });
  };
}

/** Splits the start of a text into the rows that the browser makes of it inside of an element. */
export function rowsOf(host: HTMLElement, text: string, limit: number): string[] {
  const node = document.createTextNode(text.slice(0, limit * 220));
  host.replaceChildren(node);
  const range = document.createRange();
  const rows: string[] = [];
  let [start, top] = [0, -1];
  for (let index = 0; index < node.length && rows.length < limit; index++) {
    range.setStart(node, index);
    range.setEnd(node, index + 1);
    const box = range.getClientRects()[0];
    if (!box) continue;
    if (top >= 0 && box.top > top + 3) {
      rows.push(node.data.slice(start, index));
      start = index;
    }
    top = box.top;
  }
  if (rows.length < limit) rows.push(node.data.slice(start));
  return rows.map((row) => row.replace(/\n$/, ''));
}
