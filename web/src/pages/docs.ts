import type { Heading } from '../client/match.ts';
import { html, raw, type Html } from '../html.ts';
import { icon, type IconName } from '../icons.ts';
import type { Page } from '../layout.ts';
import { flatten, type Document, type Section } from '../markdown.ts';
import { changedOn, linksFrom, site } from '../site.ts';

/** The contents at the side. Every part of the document belongs to one of these groups. */
const GROUPS: [title: string, parts: Record<string, IconName>][] = [
  ['Start', { introduction: 'idea', quickstart: 'play' }],
  ['Use it', { 'web-overview': 'browser', cli: 'terminal', 'keyref-overview': 'link' }],
  ['For organizations', { 'provider-overview': 'building', 'xkms-overview': 'server' }],
  ['Build with it', { libraries: 'code', action: 'branch', selfhost: 'globe' }],
  ['Understand it', { security: 'shield', 'arch-overview': 'chip', faq: 'help' }],
  ['More', { agents: 'robot', acknowledgments: 'person' }],
];
const ICONS: Record<string, IconName> = Object.assign({}, ...GROUPS.map(([, parts]) => parts));

const heading = ({ id, level, heading: title }: Section): Html => {
  const tag = raw(`h${level}`);
  return html`<${tag} id="${id}"><a class="anchor" href="#${id}">${title}</a></${tag}>`;
};

const KINDS: Record<number, string> = { 2: 'part', 3: 'topic', 4: 'entry' };

const section = (item: Section): Html => html`<section class="${KINDS[item.level] ?? 'entry'}" aria-labelledby="${item.id}">
${item.level === 2 ? html`<div class="part-head"><span class="part-icon">${icon(ICONS[item.id]!)}</span>${heading(item)}</div>` : heading(item)}
${item.body}
${item.children.map(section)}
</section>`;

const contents = (parts: Section[]): Html => html`<nav class="contents" id="contents" aria-label="Contents">${GROUPS.map(
  ([title, names]) => html`<div class="contents-group"><h2>${title}</h2><ol>${Object.keys(names).map((id) => {
    const part = parts.find((item) => item.id === id)!;
    return html`<li><a href="#${id}">${part.title}</a>${part.children.length > 0 && html`<div class="fold"><ol>${part.children.map((child) => html`<li><a href="#${child.id}">${child.title}</a></li>`)}</ol></div>`}</li>`;
  })}</ol></div>`,
)}</nav>`;

/** Below this width, the contents open from here. */
const bar = (): Html => html`<div class="bar"><button type="button" class="bar-contents" aria-expanded="false" aria-controls="contents" data-contents>${icon('list')}<span data-current>Contents</span>${icon('chevron')}</button></div><div class="reading" aria-hidden="true"></div>`;

export function docsPage(document: Document): Page {
  const known = GROUPS.flatMap(([, parts]) => Object.keys(parts));
  if (known.join() !== document.parts.map(({ id }) => id).join()) throw new Error('The contents have to name all parts, in the order of the document');
  const link = linksFrom('docs/');
  const description = 'How to use Xipher in the browser, in the terminal and in your own programs: keys and passwords, passkeys, key references, credential providers, XKMS, the libraries and the encryption behind it.';
  return {
    path: 'docs/',
    name: 'docs',
    title: 'Xipher documentation: web app, command line, libraries and XKMS',
    description,
    isPublic: true,
    scripts: ['site'],
    bar: bar(),
    facts: [
      {
        '@type': 'TechArticle',
        '@id': `${site.url('docs/')}#article`,
        headline: 'Xipher documentation',
        description,
        url: site.url('docs/'),
        inLanguage: 'en',
        dateModified: changedOn('../content/docs.md'),
        articleSection: document.parts.map(({ title }) => title),
        about: { '@id': `${site.url()}#software` },
        encoding: { '@type': 'MediaObject', encodingFormat: 'text/markdown', contentUrl: site.url('docs.md') },
      },
    ],
    body: html`<header class="cover">
<canvas class="stream" data-stream="quiet" aria-hidden="true"></canvas>
<div class="cover-inner">
<div data-words><h1>Xipher, <em>explained.</em></h1>
<p class="lead">${document.lead}</p></div>
<button type="button" class="cover-search glass" data-search="${link()}">${icon('search')}<span>Search commands, options and topics</span><kbd>/</kbd></button>
<nav class="tasks" aria-label="What do you want to do?"><ul>${document.tasks.map(({ want, target, name }) => html`<li><a class="task-link spot glass" href="${target}"><span class="task-icon">${icon(ICONS[target.slice(1)] ?? 'arrow')}</span><strong>${want}</strong><small>${name}${icon('arrow')}</small></a></li>`)}</ul></nav>
</div>
</header>
<div class="docs-body">
<aside class="contents-side">${contents(document.parts)}</aside>
<article class="prose">
${document.parts.map(section)}
<footer class="docs-end"><p>${icon('pencil')}<span>Something is missing, wrong or hard to understand? <a href="${site.github}/edit/main/web/content/docs.md" rel="noopener">Improve this document</a> or <a href="${site.github}/issues/new" rel="noopener">tell us about it</a>.</span></p></footer>
</article>
<nav class="rail" aria-label="In this part" data-rail hidden><p>In this part</p><ol></ol><div class="rail-tools"><button type="button" data-markdown="${link('docs.md')}">${icon('copy')}<span>Copy as Markdown</span></button><a href="#content">${icon('up')}Back to the start</a></div></nav>
</div>`,
  };
}

/** What the search looks through: every heading, with its text, its other names and the rows of its tables. */
export const searchIndex = (document: Document): Heading[] =>
  document.parts.flatMap((part) => flatten([part]).map(({ id, title, text, also, rows, level }) => ({ id, title, part: level === 2 ? '' : part.title, text, ...(also.length > 0 && { also }), rows })));
