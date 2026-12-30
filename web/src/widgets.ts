import type { Tokens } from 'marked';
import { html, raw, type Html } from './html.ts';
import { icon, type IconName } from './icons.ts';
import { renderToken, type Widget } from './markdown.ts';

/** Looks like random bytes, but it is always the same. */
function bytes(count: number, seed: number): string {
  let state = seed;
  return Array.from({ length: count }, () => {
    state = (Math.imul(state, 1103515245) + 12345) >>> 0;
    return ((state >>> 16) & 255).toString(16).padStart(2, '0');
  }).join(' ');
}

/** All parts of a message. Three switches decide which of them it needs, and the style sheet does the rest. */
const format: Widget = ([block]) => {
  const known = block?.type === 'code' ? (block as Tokens.Code).text : '';
  // Nobody remembers this figure when the format or its description changes.
  for (const fact of ['0 = public key, 1 = public key of a password', '2 = secret key, 3 = password', '19 bytes', '16-byte salt', '0 + 32-byte one-time', '2 + 32 bytes for X25519 + 1568 bytes for ML-KEM', '24 bytes', '64 KB of ciphertext + 16-byte tag'])
    if (!known.includes(fact)) throw new Error(`The figure of the data format says something else than the text: ${fact}`);

  const part = (name: string, title: string, size: Html | string, text: Html | string, code: Html): Html =>
    html`<li data-part="${name}"><div><code aria-hidden="true">${code}</code><div><p><strong>${title}</strong> <small>${size}</small></p><p>${text}</p></div></div></li>`;
  const toggle = (id: string, label: string, isOn: boolean): Html => html`<div class="toggle"><input type="checkbox" role="switch" id="${id}"${isOn && raw(' checked')}><label for="${id}">${label}</label></div>`;
  /** One of these two is right, depending on the switch for post-quantum encryption. */
  const either = (hybrid: string, classic: string): Html => html`<span class="hybrid">${hybrid}</span><span class="classic">${classic}</span>`;

  return {
    used: 1,
    markup: html`<figure class="figure format">
<div class="format-choice"><fieldset><legend>Who should be able to read it?</legend><div class="segments halves"><input type="radio" name="format-reader" id="format-other" checked><label for="format-other">Somebody else</label><input type="radio" name="format-reader" id="format-self"><label for="format-self">Only you</label></div></fieldset>
<div class="format-switches">${toggle('format-password', 'With a password', false)}${toggle('format-quantum', 'Post-quantum', true)}</div></div>
<ul class="format-parts">
${part('type', 'Type', '1 byte', 'What was used to encrypt: a public key (0), the public key of a password (1), a secret key (2) or a password (3).', html`<b class="format-type"></b>`)}
${part('password', 'Password details', '19 bytes', '16 iterations, 64 MB of memory and 1 thread for Argon2id, and then a random salt.', html`<b>10 40 01</b> ${bytes(16, 9)}`)}
${part('exchange', 'Key exchange', html`${either('1601', '33')} bytes`, html`Which methods were used, a one-time public key for X25519${either(', and the 1568 bytes in which ML-KEM wraps its secret.', '.')} Only the receiver can calculate the key for the content from this.`, html`<b class="format-method"></b> ${bytes(32, 4)}<span class="format-more"><span>${bytes(24, 21)}</span></span>`)}
${part('nonce', 'Nonce', '24 bytes', 'Random, and another one for every message. So the same text never looks the same twice.', html`${bytes(24, 15)}`)}
${part('compressed', 'Compressed', '1 byte', '1 if the content was compressed before it was encrypted, otherwise 0.', html`<b>01</b>`)}
${part('chunks', 'Chunks', '64 KB each, and a tag of 16 bytes', 'Your content. The tag at the end of each chunk reveals every change.', html`${bytes(32, 33)}`)}
</ul>
<figcaption>That makes <b class="format-total"></b> bytes around your content, and a tag of 16 for every chunk.</figcaption>
</figure>`,
  };
};

/** None of these are real. The same key arrives that was sealed. */
const KEY = 'XSK_AAAC3FQY7LMB';
const SEALED = 'XCT_AEAQGNJ4ZAWI';
const PUBLIC = 'XPK_AAAAFYLBTLNO';

/** The way of a key from a provider to the app. The four steps come from the text. */
const exchange: Widget = ([list, block]) => {
  const items = list?.type === 'list' ? (list as Tokens.List).items : [];
  if (items.length !== 4 || block?.type !== 'code') throw new Error('The exchange needs its four steps, and the drawing for those who only see the text');

  const fact = (step: number, symbol: IconName, text: Html | string, note: string, tone = ''): Html => html`<p class="fact${tone && ` ${tone}`}" data-at="${step}">${icon(symbol)}<b>${text}</b><small>${note}</small></p>`;
  const place = (symbol: IconName, title: string, content: Html): Html => html`<div class="window"><div class="window-bar">${icon(symbol)}<span>${title}</span></div><div class="window-rows">${content}</div></div>`;
  const way = (step: number, name: string, text: string, note: string): Html => html`<div class="way ${name}" data-at="${step}"><div class="tube"><div><p><span>${text}</span><span>${text}</span></p></div></div><small>${note}</small></div>`;
  return {
    used: 2,
    markup: html`<figure class="figure exchange" data-figure="exchange">
<div class="exchange-stage" aria-hidden="true">
${place('browser', 'The app', html`${fact(1, 'key', 'XSK_AAAKPQ7D2VTE', 'one-time key, stays here', 'open')}${fact(1, 'lock', PUBLIC, 'its public key, goes along', 'cipher')}${fact(4, 'key', html`<span data-turn="${SEALED}">${KEY}</span>`, 'only this tab can open it', 'open')}`)}
<div class="exchange-ways">${way(1, 'out', `?xpk=${PUBLIC}3Y73VIAFLABY3D2JRVGXF4K&state=Yk9fQ&xcb=https://xipher.org/`, 'Please send me a key')}${way(3, 'home', `#xck=${SEALED}GFONJGSJIENSZRFSIQBJUGV&state=Yk9fQ`, 'Here it is, sealed')}</div>
${place('building', 'Your provider', html`${fact(2, 'person', 'alice@example.com', 'has signed in')}${fact(2, 'check', 'xipher.org', 'is on the list of callbacks')}${fact(2, 'lock', html`<span data-turn="${KEY}">${SEALED}</span>`, 'the key, sealed', 'cipher')}`)}
</div>
<ol class="exchange-steps">${items.map(({ tokens }, index) => html`<li data-step="${index + 1}"><b class="step-number">${index + 1}</b><div>${tokens.map(renderToken)}</div></li>`)}</ol>
</figure>`,
  };
};

const SOURCES: [IconName, string, string][] = [
  ['key', 'A KMS', 'calculates it'],
  ['chip', 'An HSM', 'calculates it'],
  ['lock', 'A secret manager', 'keeps it'],
  ['terminal', 'Your own script', 'does it your way'],
];
/** Whom a key can belong to, and what kind of owner that is */
export const OWNERS: [symbol: IconName, name: string, kind: string, key: string][] = [
  ['person', 'alice@example.com', 'Person', 'XPK_AAAAFYCGXH3T'],
  ['people', 'cloud-engineering', 'Group', 'XPK_AAAAEPRIQ7LK'],
  ['gear', 'payment-service', 'Service', 'XPK_AAAAFPVI2MZD'],
];

/**
 * Curves from several places to one, or the other way round. Both rows have their items next to each other, all of the
 * same width. The light lies on top of the wires, and the style sheet lets it flow down.
 */
export const wires = (count: number, name: 'in' | 'out'): Html => {
  const paths = Array.from({ length: count }, (_, index) => {
    const [side, middle] = [((index + 0.5) * 100) / count, 50];
    const [from, to] = name === 'in' ? [side, middle] : [middle, side];
    return html`<path d="M${from.toFixed(2)} 0C${from.toFixed(2)} 58 ${to.toFixed(2)} 42 ${to.toFixed(2)} 100" vector-effect="non-scaling-stroke"/>`;
  });
  const lines = (className: string): Html => html`<svg${className && raw(` class="${className}"`)} viewBox="0 0 100 100" preserveAspectRatio="none">${paths}</svg>`;
  return html`<div class="wires ${name}" aria-hidden="true">${lines('')}${name === 'out' && lines('light')}</div>`;
};

/** Whoever drops the seed in, everything after that is always the same. */
export const seedFigure = (): Html => html`<figure class="figure seed" data-figure="seed">
<fieldset class="seed-sources"><legend>Where the seed comes from</legend>${SOURCES.map(([symbol, title, text], index) => html`<input type="radio" name="seed-source" id="seed-source-${index + 1}"${index === 0 && raw(' checked')}><label for="seed-source-${index + 1}">${icon(symbol)}<b>${title}</b><small>${text}</small></label>`)}</fieldset>
${wires(SOURCES.length, 'in')}
<div class="window seed-server"><div class="window-bar">${icon('server')}<span>Your XKMS</span></div><div class="window-rows"><p class="fact" data-seed-file>${icon('file')}<b>/run/xkms/seed</b><small>read once, then deleted</small></p><p class="fact" data-seed-memory>${icon('chip')}<b>${bytes(14, 77)} …</b><small>the seed, now only in memory</small></p></div></div>
${wires(OWNERS.length, 'out')}
<ul class="seed-keys">${OWNERS.map(([symbol, name, , key]) => html`<li>${icon(symbol)}<b>${name}</b><code>${key}</code></li>`)}</ul>
<figcaption>Who drops the seed in is up to you. Everything after that is always the same.</figcaption>
</figure>`;

/** Figures in the documentation, by the name that the Markdown gives them. */
export const docsWidgets: Record<string, Widget> = { format, exchange, seed: () => ({ markup: seedFigure(), used: 0 }) };
