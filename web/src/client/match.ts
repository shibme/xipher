/* What the search finds, and in which order. Nothing in here needs a page, so the tests can ask it as well. */

/** A heading of the documentation, or a row of a table below it, such as an option. */
export interface Entry {
  id: string;
  title: string;
  part: string;
  text: string;
  /** What others call it. These words are not in the text. */
  also?: string[];
  isRow?: boolean;
}
export type Heading = Omit<Entry, 'isRow'> & { rows: [name: string, text: string][] };

export interface Answer {
  /** What was searched for in the end. That is something else if there was a typo. */
  query: string;
  words: string[];
  entries: Entry[];
}

export const entriesOf = (headings: Heading[]): Entry[] => headings.flatMap(({ rows, ...heading }) => [heading, ...rows.map(([title, text]) => ({ id: heading.id, title, part: heading.title, text, isRow: true }))]);

export const wordsOf = (text: string): string[] => text.toLowerCase().split(/\s+/).filter(Boolean);

/** Somebody might ask in a whole sentence. */
const SMALL = new Set('a an and are be can do does for from how i in is it me my of on or the to what when where which who why with you your'.split(' '));

/** Where a word starts with these letters, or -1. */
export const startOf = (text: string, letters: string): number => {
  for (let at = text.indexOf(letters); at >= 0; at = text.indexOf(letters, at + 1)) if (!/[\p{L}\d]/u.test(text[at - 1] ?? '')) return at;
  return -1;
};

/** Where a text has a word, or -1. Short ones are in the middle of many others, so there only the start of a word counts. */
export const placeOf = (text: string, word: string): number => (word.length < 4 ? startOf(text, word) : text.indexOf(word));
const has = (text: string, word: string): boolean => placeOf(text, word) >= 0;

/** The other name that has led to an entry, unless the words are in its text anyway */
export const otherName = ({ title, part, text, also = [] }: Entry, { query, words }: Answer): string | undefined => {
  const all = `${title} ${part} ${text}`.toLowerCase();
  if (words.every((word) => has(all, word))) return undefined;
  const fits = (test: (name: string) => boolean): string | undefined => also.find((name) => test(name.toLowerCase()));
  return fits((name) => name === query) ?? fits((name) => name.startsWith(query)) ?? fits((name) => words.some((word) => startOf(name, word) >= 0));
};

function rank(entry: Entry, query: string, words: string[], needed: number): number {
  const { title, part, text, also = [], isRow } = entry;
  const [name, all, others] = [title.toLowerCase(), `${title} ${part} ${text}`.toLowerCase(), also.join('\n').toLowerCase()];
  const found = words.filter((word) => has(all, word) || startOf(others, word) >= 0);
  if (!found.length || found.length < needed) return 0;
  let score = (all.includes(query) ? 30 : 0) - (isRow ? 50 : 0) - 40 * (words.length - found.length);
  if (name.includes(query)) score += startOf(name, query) < 0 ? 30 : 60;
  if (name === query) score += 50;
  if (others.split('\n').includes(query)) score += 110;
  else if (startOf(others, query) >= 0) score += 45;
  for (const word of found) {
    if (startOf(name, word) >= 0) score += 34;
    else if (has(name, word)) score += 16;
    else if (startOf(others, word) >= 0) score += 20;
    score += Math.min(6, all.split(word).length - 1);
  }
  return Math.max(1, 200 + score - Math.min(8, title.length / 10));
}

const best = (entries: Entry[], query: string, words: string[], needed = words.length): Entry[] =>
  entries
    .map((entry) => [rank(entry, query, words, needed), entry] as const)
    .filter(([score]) => score > 0)
    .sort(([a], [b]) => b - a)
    .slice(0, 14)
    .map(([, entry]) => entry);

/** How many letters are wrong, missing, too much or have changed places. Stops as soon as it is more than the limit. */
function distance(a: string, b: string, limit: number): number {
  let [before, last] = [[] as number[], Array.from({ length: b.length + 1 }, (_, index) => index)];
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      const isSame = a[i - 1] === b[j - 1];
      row[j] = Math.min(last[j]! + 1, row[j - 1]! + 1, last[j - 1]! + (isSame ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) row[j] = Math.min(row[j]!, before[j - 2]! + 1);
    }
    if (Math.min(...row) > limit) return Infinity;
    [before, last] = [last, row];
  }
  return last[b.length]!;
}

/** The word that somebody meant, if there is one that looks similar. Whoever still types has only written its start. */
function correct(word: string, known: Map<string, number>): string {
  const limit = word.length < 4 ? 0 : word.length < 7 ? 1 : 2;
  let [result, least] = [word, Infinity];
  for (const [other, count] of known) {
    if (other.length < word.length - limit) continue;
    const length = Math.min(...[-1, 0, 1].map((more) => distance(word, other.slice(0, word.length + more), limit)));
    if (length > limit) continue;
    // Almost everybody gets the first letter right. Then, the usual words come first.
    const score = length + (other[0] === word[0] ? 0 : 0.6) + 0.3 / (1 + count) + Math.abs(other.length - word.length) / 100;
    if (score < least) [result, least] = [other, score];
  }
  return result;
}

let counted: { entries: Entry[]; known: Map<string, number> } | undefined;

/** All words in the documentation, and how often they appear. */
function vocabulary(entries: Entry[]): Map<string, number> {
  if (counted?.entries === entries) return counted.known;
  const known = new Map<string, number>();
  for (const { title, text, also = [] } of entries) for (const [word] of `${title} ${text} ${also.join(' ')}`.toLowerCase().matchAll(/\p{L}[\p{L}\d]{3,}/gu)) known.set(word, (known.get(word) ?? 0) + 1);
  counted = { entries, known };
  return known;
}

export function search(entries: Entry[], typed: string): Answer {
  let query = typed.trim().toLowerCase();
  let words = wordsOf(query);
  let found = best(entries, query, words);
  if (!found.length && words.length) {
    const everything = entries.map(({ title, part, text, also = [] }) => `${title} ${part} ${text} ${also.join(' ')}`).join('\n').toLowerCase();
    words = words.map((word) => (everything.includes(word) ? word : correct(word, vocabulary(entries))));
    query = words.join(' ');
    found = best(entries, query, words);
  }
  const important = words.filter((word) => !SMALL.has(word));
  // If nothing has all of the words, whatever has most of them is the best that there is.
  for (let needed = important.length; !found.length && needed > 0 && needed * 2 >= important.length; needed--) found = best(entries, query, important, needed);
  return { query, words: important.length ? important : words, entries: found };
}
