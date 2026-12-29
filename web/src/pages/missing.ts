import { html } from '../html.ts';
import { icon } from '../icons.ts';
import type { Page } from '../layout.ts';
import { linksFrom } from '../site.ts';

export function missingPage(): Page {
  const link = linksFrom('404.html');
  return {
    path: '404.html',
    name: 'missing',
    title: 'Page not found · Xipher',
    description: 'This page does not exist.',
    scripts: ['site'],
    body: html`<section class="missing">
<canvas class="stream" data-stream="quiet" aria-hidden="true"></canvas>
<p class="missing-code" aria-hidden="true" data-reveal="404 not found">XCT_4N0TF0UND</p>
<h1>Nothing to decrypt here</h1>
<p class="lead">This page doesn’t exist, or it has moved. The search finds everything in the documentation.</p>
<div class="actions"><a class="button primary large" href="${link()}">Open the app${icon('arrow')}</a><a class="button large" href="${link('docs/')}">${icon('book')}Documentation</a></div>
</section>`,
  };
}
