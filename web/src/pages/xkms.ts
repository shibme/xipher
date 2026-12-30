import { html, raw, type Html } from '../html.ts';
import { icon, type IconName } from '../icons.ts';
import type { Page } from '../layout.ts';
import { codeBlock, flatten, tabs, type Document } from '../markdown.ts';
import { linksFrom, site, type Link } from '../site.ts';
import { OWNERS, seedFigure, wires } from '../widgets.ts';
import { checkSamples, head, more, press, tile, view, way } from './pieces.ts';

/** None of this is real. It says who has signed in, and everybody could read it. */
const TOKEN = [{ alg: 'ES256', kid: 'corp-sso' }, { iss: 'https://sso.example.com', email: 'alice@example.com', groups: ['cloud-engineering', 'security'] }].map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.');
const SEALED = 'XCT_AEAQGNJ4ZAWIGFONJGSJIENSZRFSIQBJUGVE5M6UAFZHKZSWHE6WH7XTOBV2V5XNUXE2WHIJJGFSRFG';
const SECRET = 'XSK_AAAC3FQY7LMB';
const ALICE = OWNERS[0]![3];
const TEAM = 'xkms.example.com/xpk/corp-sso/group/cloud-engineering';
const MESSAGE = 'Secret for the cloud team';

/** Whom Alice can be, how the app calls that, and which public key it gets */
const IDENTITIES: [symbol: IconName, name: string, kind: string, shown: string, key: string][] = [
  ['person', 'alice@example.com', 'Person', 'Alice', `${ALICE}VN5Q2WKZ7RDFYB4MPU6CLXJAOSE3THIG5NV`],
  ['people', 'cloud-engineering', 'Group', 'cloud-engineering', `${OWNERS[1]![3]}D4MZWCYB2XTFU7GNJ5ESAVHO6PKRIQ3LWD`],
  ['people', 'security', 'Group', 'security', 'XPK_AAAAGWOX5BTEJ2VRQ7NCMHZP3KYDUF6SLAI4GXWOB5T'],
];

/** From the sign-in that everybody knows to a key in the app. The addresses in the windows tell where somebody is. */
const passage = (): Html => {
  const step = (title: string, text: string, picture: Html): Html => html`<li><div class="how-picture">${picture}</div>
<div class="how-words"><i aria-hidden="true"></i><h2>${title}</h2><p>${text}</p></div></li>`;
  /** One of these can be seen, and the style sheet knows which one. */
  const each = (show: (identity: (typeof IDENTITIES)[number]) => Html): Html[] => IDENTITIES.map((identity, index) => html`<span data-identity="${index + 1}">${show(identity)}</span>`);
  const hidden = raw(' aria-hidden="true"');
  return html`<div class="scene passage telling" data-sign-in>
<ol class="how-steps">
${step(
    'Sign in as always',
    'With Google, Okta, Keycloak, Dex or anything else that speaks OpenID Connect. Nobody needs another account.',
    html`${view('sso.example.com', html`<strong>Sign in</strong><p class="mini-line">${icon('person')}alice@example.com</p><p class="mini-line">${icon('password')}<span data-dots>••••••••••</span></p>${press('arrow', 'Sign in', 'Signed in')}`, hidden)}${way(TOKEN, 'shield', 'A signed token says who it is', 'plain')}`,
  )}
${step(
    'Choose who you are',
    'Yourself, or one of your groups. XKMS calculates the key that belongs to it, and stores nothing.',
    html`${view(
      'xkms.example.com',
      html`<strong id="identity-title">Choose an identity</strong><div class="who">${IDENTITIES.map(
        ([symbol, name, kind], index) => html`<input type="radio" name="identity" id="identity-${index + 1}"${index === 0 && raw(' checked')}><label for="identity-${index + 1}"><span class="who-icon">${icon(symbol)}</span><span><b>${name}</b><small>${kind}</small></span>${icon('check')}</label>`,
      )}</div>`,
      raw(' role="radiogroup" aria-labelledby="identity-title"'),
    )}${way(`#xck=${SEALED}`, 'lock', 'The key, sealed on its way')}`,
  )}
${step(
    'Your key is there',
    'Share your link, and only you can read the answers. With the key of a group, everybody in it can.',
    view(
      'xipher.org',
      html`<p class="owner" role="status">${each(([symbol, , , shown]) => html`<span class="badge">${icon(symbol)}</span><strong>${shown}</strong>`)}</p><p class="mini-field cipher">${each(([, , , shown, key]) => html`<span data-link>xipher.org/?xn=${encodeURIComponent(shown)}#${key}</span>`)}</p>${press('copy', 'Copy link')}`,
    ),
  )}
</ol>
</div>`;
};

const everybody = (link: Link): Html => {
  const reader = (name: string): Html => html`<li><span class="badge">${name[0]}</span><b>${name}</b><span class="team-text" data-opens="${MESSAGE}" data-after="900">${MESSAGE}</span></li>`;
  const device = (symbol: IconName, name: string, index: number): Html => html`<li>${icon(symbol)}<b>${name}</b><code data-scramble="${ALICE}" data-after="${300 + index * 420}">${ALICE}</code></li>`;
  return html`<section class="band">
${head(html`For people, teams <em>and services.</em>`, 'Each of them has a key, and anybody can write to them without asking for it first.')}
<div class="tiles">
${tile(
    'team',
    'Write to a whole team',
    'Public keys have addresses. Whoever knows the name of a team can encrypt for it, and everybody in it can decrypt that.',
    html`<p class="chip">${icon('link')}<b>${TEAM}</b></p>${wires(3, 'out')}<ul class="team-readers">${['Alice', 'Bob', 'Carol'].map(reader)}</ul>`,
    more('Find a public key', link('docs/#xkms-pubkeys')),
  )}
${tile(
    'service',
    'Services bring a token',
    'A pipeline or a server sends the token that it already has, and gets its key back. No browser is involved.',
    html`<p class="chip">${icon('gear')}<b>Bearer ${TOKEN.slice(0, 12)}…</b></p><p class="chip open">${icon('key')}<b data-scramble="${SECRET}" data-after="350">${SECRET}</b></p>`,
    more('Get a key', link('docs/#xkms-credentials')),
  )}
${tile(
    'list',
    'Only for apps that you know',
    'XKMS only sends keys to the web apps on your list. A link that leads anywhere else is refused.',
    html`<p class="chip">${icon('check', 'same')}<b>xipher.int.example.com</b></p><p class="chip refused">${icon('close')}<b>xipher.example.net</b></p>`,
    more('Use it with the web app', link('docs/#xkms-browser')),
  )}
${tile(
    'again',
    'A new laptop, the same key',
    'XKMS calculates the key from who somebody is. So it is the same one on every device, and a lost laptop is no lost key.',
    html`<ul class="devices">${device('laptop', 'Laptop', 0)}${device('phone', 'Phone', 1)}${device('laptop', 'New laptop', 2)}</ul>`,
  )}
</div>
</section>`;
};

const seed = (link: Link): Html => {
  const step = (title: string, text: string): Html => html`<li><h3>${title}</h3><p>${text}</p></li>`;
  return html`<section class="band" id="seed">
${head(html`Drop in a seed. <em>XKMS does the rest.</em>`, 'Every key is calculated from one master seed. XKMS expects it in a file when it starts. How it gets there is up to you.')}
<div class="drop-in glass" data-enter>
<ol class="drop-steps">
${step('You drop it in', 'A KMS, an HSM, a secret manager or your own script: XKMS doesn’t care where the seed comes from.')}
${step('XKMS picks it up', 'It reads the file once, refuses a seed that is obviously too weak, and deletes the file.')}
${step('It stays in memory', 'From then on, the seed only exists in the running process.')}
</ol>
${seedFigure()}
<p class="drop-note">Whoever has the seed can calculate every key, so choose the source with care. With a KMS or HSM that calculates it at every start, the seed is never stored anywhere. ${more('Ways to drop it in', link('docs/#xkms-seed'))}</p>
</div>
</section>`;
};

const HELM = 'helm repo add xipher https://xipher.org/charts\nhelm install xkms xipher/xkms -f values.yaml';
const PROGRAM = 'xipher kms --config /path/to/xkms.yaml';

const run = (link: Link): Html => html`<section class="band" id="run">
${head(html`Run it <em>where you want.</em>`, html`It is part of the command line, and there is a Helm chart for Kubernetes. Your XKMS describes its own API at <code class="keep">/docs</code>, always for the version that you run.`)}
<div class="get glass" data-enter><div><h3>${icon('server')}Start it</h3><p>One program, one file with settings, and one seed. ${more('All settings', link('docs/#xkms-config'))}</p></div>${tabs(
  'run',
  [
    { title: 'Kubernetes', icon: 'cube', body: codeBlock(HELM, 'bash') },
    { title: 'Command line', icon: 'terminal', body: codeBlock(PROGRAM, 'bash') },
  ],
  'How do you want to run it?',
)}</div>
<div class="limits" data-enter><div><h3>What XKMS can’t do for you</h3><p>An organization that hands out keys takes on responsibility. So it is better to know this before.</p><p>${more('Read the details', link('docs/#xkms-limits'))}</p></div>
<ul>${[
  'It can’t keep secrets from those who run it.',
  'It can’t take a key back from somebody who leaves.',
  'It can’t replace a single key.',
  'It can’t bring back a lost seed.',
].map((text) => html`<li>${icon('close')}<span>${text}</span></li>`)}</ul></div>
<ul class="xkms-links" data-enter>${(
  [
    ['file', 'Example configuration', link('xkms/xkms.example.yaml'), ' rel="external"'],
    ['book', 'API documentation', link('docs/#xkms-api-docs'), ''],
    ['cube', 'Kubernetes', link('docs/#xkms-helm'), ''],
    ['building', 'Build your own provider', link('docs/#provider-overview'), ''],
    ['code', 'Source code', `${site.github}/tree/main/rust/crates/xipher-kms`, ' rel="noopener"'],
  ] as const
).map(([symbol, label, address, attributes]) => html`<li><a href="${address}"${raw(attributes)}>${icon(symbol)}${label}</a></li>`)}</ul>
</section>`;

export function xkmsPage(document: Document): Page {
  const link = linksFrom('xkms/');
  checkSamples(flatten(document.parts), [HELM, PROGRAM]);
  return {
    path: 'xkms/',
    name: 'xkms',
    title: 'Xipher KMS: a key for everybody in your organization',
    description: 'Xipher KMS (XKMS) is a credential provider for Xipher that you run yourself. People and services sign in with OpenID Connect and get their key. All keys are calculated from one seed, and nothing is stored.',
    isPublic: true,
    scripts: ['site'],
    body: html`<section class="cover">
<canvas class="stream" data-stream="quiet" aria-hidden="true"></canvas>
<div class="cover-inner">
<div data-words><h1>A key for everybody in your <em>organization.</em></h1>
<p class="lead">Xipher KMS runs on your own servers. People and services sign in the way they always do, and get their Xipher key.</p></div>
<div class="actions"><a class="button primary large" href="${link('docs/#xkms-overview')}">Read the documentation${icon('arrow')}</a><a class="button large" href="#run">${icon('server')}Run it</a></div>
</div>
${passage()}
</section>
<div class="story">
${everybody(link)}
${seed(link)}
${run(link)}
</div>`,
  };
}
