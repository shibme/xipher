import { escape } from '../html.ts';
import { calm, one } from './dom.ts';
import { entriesOf, otherName, placeOf, search, startOf, type Answer, type Entry, type Heading } from './match.ts';
import { iconMarkup } from './symbols.ts';
import { openTabAround } from './tabs.ts';

const FIRST = ['quickstart', 'web-keys', 'cli-install', 'cli-encrypt', 'keyref-hosting', 'xkms-overview', 'limits'];

let dialog: HTMLDialogElement | undefined;
let entries: Entry[] = [];
let answer: Answer = { query: '', words: [], entries: [] };
let chosen = 0;
let home = '';
let lit = 0;

/** Lights up the words that were searched for. */
function mark(text: string): string {
  if (!answer.words.length) return escape(text);
  const words = answer.words.map((word) => (word.length < 4 ? '(?<![\\p{L}\\d])' : '') + word.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&'));
  return text
    .split(new RegExp(`(${words.join('|')})`, 'giu'))
    .map((piece, index) => (index % 2 ? `<mark>${escape(piece)}</mark>` : escape(piece)))
    .join('');
}

function excerpt(entry: Entry): string {
  const { text } = entry;
  const other = otherName(entry, answer);
  if (other) return `<mark>${escape(other)}</mark> · ${mark(text.slice(0, 130))}`;
  const lower = text.toLowerCase();
  const found = [answer.query, ...answer.words].map((word) => placeOf(lower, word)).find((position) => position >= 0) ?? 0;
  const start = Math.max(0, text.lastIndexOf(' ', Math.max(0, found - 34)) + 1);
  return `${start > 0 ? '… ' : ''}${mark(text.slice(start, start + 150))}`;
}

function show(): void {
  const typed = one<HTMLInputElement>('input', dialog).value.trim().toLowerCase();
  answer = search(entries, typed);
  const isEmpty = !typed;
  const results = isEmpty ? FIRST.map((id) => entries.find((entry) => entry.id === id)!).filter(Boolean) : answer.entries;
  const title = isEmpty ? 'Often needed' : results.length && answer.query !== typed ? `Results for <b>${escape(answer.query)}</b>` : '';
  one('.search-results', dialog).innerHTML =
    (title && `<p class="search-title">${title}</p>`) +
      results.map((entry, index) => `<a href="${home}docs/#${entry.id}" id="result-${index}" role="option" tabindex="-1" aria-selected="false"${entry.isRow ? ` data-row="${escape(entry.title)}"` : ''}><strong><span>${mark(entry.title)}</span><small>${escape(entry.part)}</small></strong><p>${excerpt(entry)}</p></a>`).join('') ||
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
  const query = link.dataset.row ?? answer.query;
  const words = link.dataset.row ? [] : answer.words.filter((word) => word.length > 2);
  dialog!.close();
  const target = link.pathname === location.pathname ? document.getElementById(link.hash.slice(1)) : null;
  if (!target) {
    location.href = query ? `${link.href}:~:text=${encodeURIComponent(query)}` : link.href;
    return;
  }
  history.pushState(null, '', link.hash);
  dispatchEvent(new HashChangeEvent('hashchange'));
  const section = target.closest('section') ?? target;
  const range = query ? find(section, [query.toLowerCase(), ...words]) : undefined;
  const parent = range?.startContainer.parentElement;
  if (parent) openTabAround(parent);
  const isNear = range && range.getBoundingClientRect().top - target.getBoundingClientRect().top < innerHeight * 0.6;
  (range && !isNear ? parent! : target).scrollIntoView({ block: range && !isNear ? 'center' : 'start', behavior: calm.matches ? 'instant' : 'smooth' });
  if (!('highlights' in CSS)) return;
  clearTimeout(lit);
  CSS.highlights.delete('found');
  if (range) {
    CSS.highlights.set('found', new Highlight(range));
    lit = window.setTimeout(() => CSS.highlights.delete('found'), 4500);
  }
}

/** The first place in a section where one of these texts starts a word. */
function find(section: Element, texts: string[]): Range | undefined {
  const walker = document.createTreeWalker(section, NodeFilter.SHOW_TEXT);
  for (const text of texts) {
    walker.currentNode = section;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const start = startOf(node.textContent!.toLowerCase(), text);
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
    entries = entriesOf(headings);
  }
  show();
}
