import { escape } from '../html.ts';
import { iconMarkup } from './symbols.ts';
import { calm, one } from './dom.ts';
import { openTabAround } from './tabs.ts';

/** A heading, or a row of a table below it, such as an option. */
interface Entry {
  id: string;
  title: string;
  part: string;
  text: string;
  isRow?: boolean;
}
type Heading = Omit<Entry, 'isRow'> & { rows: [name: string, text: string][] };

const FIRST = ['quickstart', 'web-keys', 'cli-install', 'cli-encrypt', 'keyref-hosting', 'xkms-overview', 'limits'];

let dialog: HTMLDialogElement | undefined;
let entries: Entry[] = [];
let words: string[] = [];
let chosen = 0;
let home = '';

const wordsOf = (text: string): string[] => text.toLowerCase().split(/\s+/).filter(Boolean);
const quote = (text: string): string => text.replace(/[^\w\s]/g, '\\$&');

function rank({ title, part, text, isRow }: Entry, query: string): number {
  const [name, all] = [title.toLowerCase(), `${title} ${part} ${text}`.toLowerCase()];
  if (!words.every((word) => all.includes(word))) return 0;
  let score = (all.includes(query) ? 30 : 0) - (isRow ? 25 : 0);
  if (name.includes(query)) score += 60;
  if (name === query) score += 50;
  for (const word of words) {
    if (new RegExp(`(^|[^a-z])${quote(word)}`).test(name)) score += 34;
    else if (name.includes(word)) score += 16;
    score += Math.min(6, all.split(word).length - 1);
  }
  return Math.max(1, score - Math.min(8, title.length / 10));
}

const mark = (text: string): string => (words.length ? escape(text).replace(new RegExp(words.map((word) => quote(escape(word))).join('|'), 'gi'), '<mark>$&</mark>') : escape(text));

function excerpt({ text }: Entry, query: string): string {
  const lower = text.toLowerCase();
  const found = [query, ...words].map((word) => (word ? lower.indexOf(word) : 0)).find((position) => position >= 0) ?? 0;
  const start = Math.max(0, text.lastIndexOf(' ', Math.max(0, found - 34)) + 1);
  return `${start > 0 ? '… ' : ''}${mark(text.slice(start, start + 150))}`;
}

function show(): void {
  const query = one<HTMLInputElement>('input', dialog).value.trim().toLowerCase();
  words = wordsOf(query);
  const results = words.length
    ? entries
        .map((entry) => [rank(entry, query), entry] as const)
        .filter(([score]) => score > 0)
        .sort(([a], [b]) => b - a)
        .slice(0, 14)
        .map(([, entry]) => entry)
    : FIRST.map((id) => entries.find((entry) => entry.id === id)!).filter(Boolean);
  one('.search-results', dialog).innerHTML =
    (words.length ? '' : '<p class="search-title">Often needed</p>') +
      results.map((entry, index) => `<a href="${home}docs/#${entry.id}" id="result-${index}" role="option" tabindex="-1" aria-selected="false"${entry.isRow ? ` data-row="${escape(entry.title)}"` : ''}><strong><span>${mark(entry.title)}</span><small>${escape(entry.part)}</small></strong><p>${excerpt(entry, query)}</p></a>`).join('') ||
    '<p class="search-empty">Nothing found. Try another word.</p>';
  choose(0);
}

function choose(index: number): void {
  const results = [...dialog!.querySelectorAll('[role=option]')];
  chosen = results.length ? (index + results.length) % results.length : 0;
  results.forEach((result, position) => result.setAttribute('aria-selected', String(position === chosen)));
  results[chosen]?.scrollIntoView({ block: 'nearest' });
  one('input', dialog).setAttribute('aria-activedescendant', results.length ? `result-${chosen}` : '');
}

function close(): void {
  const element = dialog!;
  if (!element.open) return;
  element.classList.add('leaving');
  setTimeout(() => {
    element.classList.remove('leaving');
    element.close();
  }, calm.matches ? 0 : 150);
}

/** Goes to the section, and lights up the words that were searched for. */
function visit(link: HTMLAnchorElement): void {
  const query = link.dataset.row ?? one<HTMLInputElement>('input', dialog).value.trim();
  dialog!.close();
  const target = link.pathname === location.pathname ? document.getElementById(link.hash.slice(1)) : null;
  if (!target) {
    location.href = query ? `${link.href}:~:text=${encodeURIComponent(query)}` : link.href;
    return;
  }
  history.pushState(null, '', link.hash);
  dispatchEvent(new HashChangeEvent('hashchange'));
  const section = target.closest('section') ?? target;
  const range = query ? find(section, query.toLowerCase()) : undefined;
  const parent = range?.startContainer.parentElement;
  if (parent) openTabAround(parent);
  const isNear = range && range.getBoundingClientRect().top - target.getBoundingClientRect().top < innerHeight * 0.6;
  (range && !isNear ? parent! : target).scrollIntoView({ block: range && !isNear ? 'center' : 'start', behavior: calm.matches ? 'instant' : 'smooth' });
  if (range && 'highlights' in CSS) {
    CSS.highlights.set('found', new Highlight(range));
    setTimeout(() => CSS.highlights.delete('found'), 4500);
  }
}

function find(section: Element, query: string): Range | undefined {
  const walker = document.createTreeWalker(section, NodeFilter.SHOW_TEXT);
  for (const text of [query, ...wordsOf(query)]) {
    walker.currentNode = section;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const start = node.textContent!.toLowerCase().indexOf(text);
      if (start < 0) continue;
      const range = document.createRange();
      range.setStart(node, start);
      range.setEnd(node, start + text.length);
      return range;
    }
  }
  return undefined;
}

function create(): HTMLDialogElement {
  const element = document.createElement('dialog');
  element.className = 'search';
  element.setAttribute('aria-label', 'Search the documentation');
  element.innerHTML = `<div class="search-field">${iconMarkup('search')}<input type="search" role="combobox" aria-expanded="true" aria-controls="search-results" aria-label="Search" placeholder="Search commands, options and topics" autocomplete="off" spellcheck="false" autofocus><button type="button" aria-label="Esc: close the search"><kbd>Esc</kbd></button></div>
<div class="search-results" id="search-results" role="listbox" aria-label="Results"></div>
<div class="search-keys" aria-hidden="true"><span><kbd>↑</kbd><kbd>↓</kbd>Choose</span><span><kbd>↵</kbd>Open</span><span><kbd>Esc</kbd>Close</span></div>`;
  document.body.append(element);
  one('input', element).addEventListener('input', show);
  one('button', element).addEventListener('click', close);
  element.addEventListener('click', (event) => {
    if (event.target === element) close();
    const link = (event.target as Element).closest('a');
    if (!link || event.metaKey || event.ctrlKey || event.shiftKey) return;
    event.preventDefault();
    visit(link);
  });
  element.addEventListener('pointermove', ({ target }) => {
    const link = (target as Element).closest('a');
    if (link?.ariaSelected === 'false') choose(Number(link.id.replace('result-', '')));
  });
  element.addEventListener('keydown', (event) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (step) {
      event.preventDefault();
      choose(chosen + step);
    }
    // Browsers would only empty the field first.
    if (event.key === 'Escape') {
      event.preventDefault();
      close();
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      const link = element.querySelector<HTMLAnchorElement>(`#result-${chosen}`);
      if (link) visit(link);
    }
  });
  return element;
}

export async function openSearch(address: string): Promise<void> {
  home = address;
  dialog ??= create();
  if (dialog.open) return;
  dialog.showModal();
  one<HTMLInputElement>('input', dialog).select();
  if (!entries.length) {
    const headings = (await (await fetch(document.body.dataset.index!)).json()) as Heading[];
    entries = headings.flatMap(({ rows, ...heading }) => [heading, ...rows.map(([name, text]) => ({ id: heading.id, title: name, part: heading.title, text, isRow: true }))]);
  }
  show();
}
