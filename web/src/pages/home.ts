import { html, raw } from '../html.ts';
import { icon, logo, type IconName } from '../icons.ts';
import type { Page } from '../layout.ts';
import type { Document } from '../markdown.ts';
import { linksFrom, site } from '../site.ts';
import { questionFacts, story } from './story.ts';
import { dialogs, tool } from './tool.ts';

const FACTS: [IconName, string][] = [
  ['atom', 'Post-quantum'],
  ['offline', 'Works offline'],
  ['person', 'No account'],
  ['code', 'Open source'],
];

export function homePage(document: Document): Page {
  const link = linksFrom('');
  const description = 'Share a link, and get back something that only you can read. Xipher encrypts text and files right in your browser, with post-quantum security, without an account and without a server.';
  return {
    path: '',
    name: 'home',
    title: 'Xipher: share secrets, securely',
    description,
    isPublic: true,
    scripts: ['core', 'provider', 'home'],
    // The helper that saves large files in Firefox and Safari lives in a frame of its own.
    policy: { 'frame-src': "'self'" },
    head: raw(`<!-- Self-hosters: take this line out of the comment if a credential provider runs on the same origin, such as XKMS at /login.
<meta name="xipher-same-origin-provider" content="/login">
-->`),
    facts: [
      {
        '@type': 'WebApplication',
        '@id': `${site.url()}#software`,
        name: site.name,
        url: site.url(),
        description,
        applicationCategory: 'SecurityApplication',
        operatingSystem: 'Any',
        browserRequirements: 'A browser with JavaScript and WebAssembly',
        softwareVersion: site.version,
        isAccessibleForFree: true,
        offers: { '@type': 'Offer', price: 0, priceCurrency: 'USD' },
        license: `${site.github}/blob/main/LICENSE`,
        sameAs: [site.github],
        softwareHelp: { '@type': 'CreativeWork', url: site.url('docs/') },
      },
      questionFacts(document, link),
    ],
    body: html`<section class="hero" id="start">
<canvas class="stream" data-stream aria-hidden="true"></canvas>
<div class="hero-inner">
<div class="hero-text">
<div class="emblem" data-emblem aria-hidden="true"><div>${logo('emblem')}</div></div>
<div data-words>
<div class="hero-words" data-view="self"><h1>Share secrets, <em>securely.</em></h1><p class="lead">Send a link, and get back something that only you can read. It all happens in the browser: no account, no upload.</p></div>
<div class="hero-words" data-view="send"><h1>Write to <bdi data-receiver></bdi></h1><p class="lead">Only the owner of this link can read what you write. It is encrypted right here, before it leaves your browser.</p></div>
<div class="hero-words" data-view="open"><h1>A secret <em>for you</em></h1><p class="lead">It was encrypted for your key, so nobody else can read it.</p></div>
</div>
</div>
${tool(link)}
<ul class="facts">${FACTS.map(([symbol, text]) => html`<li>${icon(symbol)}${text}</li>`)}</ul>
</div>
<a class="cue" href="#how">How it works${icon('chevron')}</a>
</section>
${story(document, link)}
${dialogs(link)}`,
  };
}
