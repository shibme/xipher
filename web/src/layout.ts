import { createHash } from 'node:crypto';
import { html, raw, type Html } from './html.ts';
import { github, icon, logo } from './icons.ts';
import { linksFrom, site, type Link } from './site.ts';

/** The files that every build names anew, as addresses below the start of the site. */
export interface Assets {
  font: string;
  styles: string;
  early: string;
  scripts: Record<ScriptName, string>;
  search: string;
}

export type ScriptName = 'site' | 'home' | 'auth' | 'resolve' | 'core' | 'provider';
export type PageName = 'home' | 'docs' | 'auth' | 'resolve' | 'xkms' | 'go' | 'missing';

export interface Page {
  /** The folder below the start of the site: empty for the start page. */
  path: string;
  name: PageName;
  title: string;
  description: string;
  body: Html;
  /** Search engines and agents only get to know pages that make sense on their own. */
  isPublic?: boolean;
  /** Pages for a single task have no menu and no footer. */
  isTask?: boolean;
  /** A second row in the header. */
  bar?: Html;
  /** More lines for the head of the page. */
  head?: Html;
  /** Facts for search engines, in the words of schema.org. */
  facts?: object[];
  scripts: ScriptName[];
  /** What the page may do beyond the usual. */
  policy?: Record<string, string>;
}

/** Fetches the next page while somebody is still deciding to click. It only runs once somebody does. */
const RULES = JSON.stringify({ prefetch: [{ where: { and: [{ href_matches: '/*' }, { not: { href_matches: '/*\\?*' } }, { not: { selector_matches: '[download], [rel~=external]' } }] }, eagerness: 'moderate' }] });

/** A page may only load what belongs to the site, and nothing that is written into it runs. */
function policy(more: Record<string, string> = {}): string {
  const allowed = {
    'default-src': "'none'",
    'script-src': `'self' 'sha256-${createHash('sha256').update(RULES).digest('base64')}'`,
    'worker-src': "'self'",
    'style-src': "'self'",
    'img-src': "'self'",
    'font-src': "'self'",
    'connect-src': "'self'",
    'manifest-src': "'self'",
    'base-uri': "'none'",
    'form-action': "'none'",
    ...more,
  };
  return Object.entries(allowed)
    .map((rule) => rule.join(' '))
    .join('; ');
}

const NAVIGATION: [path: string, label: string][] = [
  ['#how', 'How it works'],
  ['#everywhere', 'Everywhere'],
  ['#security', 'Security'],
  ['docs/', 'Documentation'],
  ['xkms/', 'For organizations'],
];

const themeSwitch = (): Html => html`<button type="button" class="tool-button" data-theme-switch aria-label="Switch between light and dark" title="Light or dark">${icon('sun')}${icon('moon')}</button>`;

const header = ({ name, path, bar, isTask }: Page, link: Link): Html => html`<header class="top">
<div class="top-inner">
<a class="brand" href="${link()}" aria-label="Xipher, start page">${logo('top')}<span>Xipher</span></a>
${!isTask && html`<nav class="slide" aria-label="Main" data-slide>${NAVIGATION.map(([target, label]) => html`<a href="${name === 'home' && target.startsWith('#') ? target : link(target)}"${path === target && raw(' aria-current="page"')}>${label}</a>`)}</nav>`}
<div class="top-tools">
${!isTask && html`<button type="button" class="search-button" data-search="${link()}" aria-label="Search the documentation">${icon('search')}<span>Search</span><kbd>/</kbd></button>`}
${themeSwitch()}
<a class="tool-button" href="${site.github}" aria-label="Xipher on GitHub" title="GitHub" rel="noopener">${github()}</a>
</div>
</div>
${bar}
</header>`;

const footer = (link: Link): Html => html`<footer class="bottom">
<div class="bottom-inner">
<div class="bottom-brand"><a class="brand" href="${link()}">${logo('end')}<span>Xipher</span></a><p>Free software under the <a href="${site.github}/blob/main/LICENSE" rel="noopener">MIT license</a>. This site has no trackers and no cookies, and it loads nothing from anywhere else.</p><p><a class="version" href="${site.releases}" rel="noopener">Version ${site.version}</a></p></div>
<nav aria-label="Use it"><h2>Use it</h2><a href="${link()}">Web app</a><a href="${link('docs/#cli')}">Command line</a><a href="${link('docs/#libraries')}">Libraries</a><a href="${link('docs/#action')}">GitHub Action</a><a href="${link('xkms/')}">For organizations</a></nav>
<nav aria-label="Learn"><h2>Learn</h2><a href="${link('docs/#quickstart')}">Quick start</a><a href="${link('docs/#concepts')}">Keys and ciphertext</a><a href="${link('docs/#security')}">Security</a><a href="${link('docs/#arch-overview')}">Architecture</a><a href="${link('docs/#faq')}">Questions</a></nav>
<nav aria-label="Project"><h2>Project</h2><a href="${site.github}" rel="noopener">Source code</a><a href="${site.releases}" rel="noopener">Releases</a><a href="${site.github}/issues" rel="noopener">Issues</a><a href="${link('docs/#report')}">Report a weakness</a></nav>
<nav aria-label="For AI agents"><h2>For AI agents</h2><a href="${link('llms.txt')}">llms.txt</a><a href="${link('docs.md')}">docs.md</a><a href="${link('AGENTS.md')}">AGENTS.md</a><a href="${link('skills/xipher/SKILL.md')}">Skill</a></nav>
</div>
</footer>`;

export function layout(page: Page, assets: Assets): string {
  const link = linksFrom(page.path);
  const address = site.url(page.path);
  const twin = page.name === 'docs' ? 'docs.md' : 'index.md';
  const image = site.url('assets/previews/social.jpg');
  return html`<!doctype html>
<html lang="en" data-page="${page.name}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta http-equiv="Content-Security-Policy" content="${raw(policy(page.policy))}">
<title>${page.title}</title>
<meta name="description" content="${page.description}">
${page.isPublic
    ? html`<link rel="canonical" href="${address}">
<meta property="og:type" content="${page.name === 'docs' ? 'article' : 'website'}">
<meta property="og:site_name" content="Xipher">
<meta property="og:title" content="${page.title}">
<meta property="og:description" content="${page.description}">
<meta property="og:url" content="${address}">
<meta property="og:image" content="${image}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="Share secrets, securely. Letters turn into ciphertext as they pass through the Xipher logo.">
<meta name="twitter:card" content="summary_large_image">
<link rel="alternate" type="text/markdown" title="This page as Markdown" href="${link(twin)}">
<link rel="describedby" type="text/plain" title="Index for AI agents" href="${link('llms.txt')}">`
    : raw('<meta name="robots" content="noindex">')}
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#f4f6fa" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#0b0e14" media="(prefers-color-scheme: dark)">
<link rel="icon" href="${link('assets/images/logo.svg')}" type="image/svg+xml">
<link rel="apple-touch-icon" href="${link('assets/icons/logo-192x192.png')}">
<link rel="manifest" href="${link('manifest.json')}">
<link rel="preload" href="${link(assets.font)}" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${link(assets.styles)}">
<script src="${link(assets.early)}"></script>
${page.scripts.map((name) => (name === 'core' || name === 'provider' ? html`<script src="${link(assets.scripts[name])}" defer></script>\n` : html`<script type="module" src="${link(assets.scripts[name])}"></script>\n`))}${raw(`<script type="speculationrules">${RULES}</script>`)}
${page.head}
${page.facts?.length ? html`<script type="application/ld+json">${raw(JSON.stringify({ '@context': 'https://schema.org', '@graph': page.facts }).replaceAll('<', '\\u003c'))}</script>` : ''}
</head>
<body data-index="${link(assets.search)}">
<a class="skip" href="#content">Skip to the content</a>
${header(page, link)}
<main id="content">${page.body}</main>
${!page.isTask && footer(link)}
</body>
</html>
`.value;
}
