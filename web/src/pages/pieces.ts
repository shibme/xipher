/* Pieces of the pages that tell a story: the start page, and the one for organizations. */
import { html, raw, type Html } from '../html.ts';
import { icon, type IconName } from '../icons.ts';
import type { Section } from '../markdown.ts';

export const head = (title: Html, text: Html | string): Html => html`<header class="head" data-enter><h2>${title}</h2><p>${text}</p></header>`;

export const more = (label: string, address: string): Html => html`<a class="more" href="${address}">${label}${icon('arrow')}</a>`;

/** A button in a picture. It says something else after somebody has pressed it. */
export const press = (symbol: IconName, before: string, after = before, tone = ''): Html =>
  html`<span class="press${tone && ` ${tone} did`}" data-press data-before="${before}" data-after="${after}">${icon(symbol)}${icon('check')}<b>${tone ? after : before}</b></span>`;

/** What travels between two places, for everybody to see. The text is there twice, so that it can go round without an end. */
export const tube = (text: string): Html => html`<div class="tube" aria-hidden="true"><div><p><span data-tube>${text}</span><span data-tube>${text}</span></p></div></div>`;

/** A small window of a browser */
export const view = (title: string, content: Html, attributes: Html | '' = ''): Html =>
  html`<div class="window mini"${attributes}><div class="window-bar"><i></i><i></i><i></i><span>${title}</span></div><div class="mini-body">${content}</div></div>`;

/** The way from one window to the next one */
export const way = (text: string, symbol: IconName, note: string, kind = ''): Html => html`<div class="how-way${kind && ` ${kind}`}" aria-hidden="true">${tube(text)}<small>${icon(symbol)}<span>${note}</span></small></div>`;

/** A picture that moves when somebody comes along, and a few words about it */
export const tile = (kind: string, title: string, text: Html | string, picture: Html, next?: Html): Html =>
  html`<article class="card spot tile ${kind}" data-tile="${kind}" data-enter><div class="tile-picture"${kind !== 'network' && raw(' aria-hidden="true"')}>${picture}</div><div class="tile-words"><h3>${title}</h3><p>${text}</p>${next && html`<p>${next}</p>`}</div></article>`;

/** Nobody remembers these pages when the documentation changes. So every line has to be there as well. */
export function checkSamples(sections: Section[], samples: string[]): void {
  const bare = (line: string): string => line.trim().replace(/^- /, '').replace(/^run: /, '');
  const known = sections.flatMap(({ codes }) => codes.flatMap(({ text }) => text.split('\n').map(bare)));
  for (const line of samples.flatMap((sample) => sample.split('\n')).map(bare))
    if (!line.startsWith('# ') && !known.some((other) => other === line || other.startsWith(`${line} `))) throw new Error(`The documentation doesn’t know this line of another page: ${line}`);
}
