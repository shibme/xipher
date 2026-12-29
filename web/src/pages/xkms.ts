import { html, raw } from '../html.ts';
import { icon, type IconName } from '../icons.ts';
import type { Page } from '../layout.ts';
import { codeBlock, tabs } from '../markdown.ts';
import { linksFrom, site } from '../site.ts';

const POINTS: [IconName, string, string][] = [
  ['building', 'With the sign-in that you have', 'Google, Okta, Keycloak, Dex or anything else that speaks OpenID Connect. People, groups and services each get a key.'],
  ['chip', 'Nothing to store', 'Every key is calculated from one master seed and from who somebody is. There is no database with keys that could leak.'],
  ['link', 'Write to anybody by name', 'Public keys have addresses, so everybody can encrypt for a colleague or for a whole team without asking for a key first.'],
];

export function xkmsPage(): Page {
  const link = linksFrom('xkms/');
  return {
    path: 'xkms/',
    name: 'xkms',
    title: 'Xipher KMS: a key for everybody in your organization',
    description: 'Xipher KMS (XKMS) is a credential provider for Xipher that you run yourself. People and services sign in with OpenID Connect and get their key. Nothing is stored.',
    isPublic: true,
    scripts: ['site'],
    body: html`<section class="cover">
<canvas class="stream" data-stream="quiet" aria-hidden="true"></canvas>
<div class="cover-inner">
<div data-words><h1>A key for everybody in your <em>organization.</em></h1>
<p class="lead">Xipher KMS runs on your own servers. People and services sign in the way they always do, and get their Xipher key.</p></div>
<div class="actions"><a class="button primary large" href="${link('docs/#xkms-overview')}">Read the documentation${icon('arrow')}</a><a class="button large" href="${link('xkms/xkms.example.yaml')}" rel="external">${icon('file')}Example configuration</a></div>
</div>
</section>
<div class="xkms">
<ul class="cards three">${POINTS.map(([symbol, title, text]) => html`<li class="card spot"><span class="card-icon">${icon(symbol)}</span><h2>${title}</h2><p>${text}</p></li>`)}</ul>
<section class="xkms-run"><div><h2>Run it</h2><p>It is part of the command line, and there is a Helm chart for Kubernetes. Your own XKMS describes its API at <code class="keep">/docs</code> and <code class="keep">/openapi.json</code>, always for the version that you run.</p><p class="note amber">${icon('warning')}<span>Whoever has the master seed can calculate the key of everybody. Run XKMS where that much trust is acceptable.</span></p></div>
${tabs('run', [
  { title: 'Kubernetes', icon: 'cube', body: codeBlock('helm repo add xipher https://xipher.org/charts\nhelm install xkms xipher/xkms', 'bash') },
  { title: 'Command line', icon: 'terminal', body: codeBlock('xipher kms --config /path/to/xkms.yaml', 'bash') },
], 'How do you want to run it?')}</section>
<ul class="xkms-links"><li><a href="${link('docs/#xkms-config')}">${icon('list')}Configuration</a></li><li><a href="${link('docs/#xkms-api-docs')}">${icon('book')}API documentation</a></li><li><a href="${link('docs/#xkms-helm')}">${icon('cube')}Kubernetes</a></li><li><a href="${link('docs.md')}">${raw('')}${icon('robot')}docs.md for agents</a></li><li><a href="${site.github}/tree/main/rust/crates/xipher-kms" rel="noopener">${icon('code')}Source code</a></li></ul>
</div>`,
  };
}
