import { html, plain, raw, type Html } from '../html.ts';
import { icon, logo, type IconName } from '../icons.ts';
import { codeBlock, flatten, tabs, type Document, type Section } from '../markdown.ts';
import { site, type Link } from '../site.ts';

/** None of this is real. It only has the right letters. */
const LINK = 'xipher.org/#XPK_AAAAFYLBTLNO3Y73VIAFLABY3D2JRVGXF4KOANR3L6PTIACCHGI3N6QMW4UZX2KE';
const SEALED = 'XCT_AEAQGNJ4ZAWIGFONJGSJIENSZRFSIQBJUGVE5M6UAFZHKZSWHE6WH7XTOBV2V5XNUXE2WHIJJGFSRFG';
const MESSAGE = 'The code for the door is 4711.';

const head = (title: Html, text: Html | string): Html => html`<header class="head" data-enter><h2>${title}</h2><p>${text}</p></header>`;

const more = (label: string, address: string): Html => html`<a class="more" href="${address}">${label}${icon('arrow')}</a>`;

/** A button in a picture. It says something else after somebody has pressed it. */
const press = (symbol: IconName, before: string, after = before, tone = ''): Html =>
  html`<span class="press${tone && ` ${tone} did`}" data-press data-before="${before}" data-after="${after}">${icon(symbol)}${icon('check')}<b>${tone ? after : before}</b></span>`;

/** What travels between two places, for everybody to see. The text is there twice, so that it can go round without an end. */
const tube = (text: string): Html => html`<div class="tube" aria-hidden="true"><div><p><span data-tube>${text}</span><span data-tube>${text}</span></p></div></div>`;

const how = (): Html => {
  const view = (title: string, content: Html): Html =>
    html`<div class="window mini"><div class="window-bar"><i></i><i></i><i></i><span>${title}</span></div><div class="mini-body">${content}</div></div>`;
  const way = (text: string, note: string): Html => html`<div class="how-way">${tube(text)}<small>${icon('eye')}<span>${note}</span></small></div>`;
  const step = (title: string, text: string, picture: Html): Html => html`<li><div class="how-picture" aria-hidden="true">${picture}</div>
<div class="how-words"><i aria-hidden="true"></i><h3>${title}</h3><p>${text}</p></div></li>`;
  return html`<section class="how" id="how" data-how data-spy>
<div class="how-pin">
${head(html`Let others <em>read along.</em>`, 'A chat, a mail, a ticket: others can see whatever you send there. With Xipher, all they get to see is a public key and ciphertext.')}
<ol class="how-steps">
${step(
    'You send your link',
    'It contains your public key. That can only encrypt things for you, and never decrypt them. So it may go anywhere.',
    html`${view('Your browser', html`<strong>This is your link</strong><p class="mini-field cipher" data-how-link>${LINK}</p>${press('copy', 'Copy link', 'Copied')}`)}${way(LINK, 'Others see your public key')}`,
  )}
${step(
    'They write',
    'They open the link, write a message and press Encrypt. Their own browser does the work, so they need no key, no app and no account.',
    html`${view('Their browser', html`<strong>Write a secret</strong><p class="mini-field paper" data-how-write="${SEALED}">${MESSAGE}</p>${press('lock', 'Encrypt', 'Encrypted')}`)}${way(SEALED, 'Others see ciphertext')}`,
  )}
${step(
    'Only you can read it',
    'You open what comes back. Your browser decrypts it with your secret key, and that one has never left it.',
    view('Your browser', html`<strong>A secret for you</strong><p class="mini-field paper" data-how-read="${SEALED}">${MESSAGE}</p>${press('lock', 'Decrypt', 'Decrypted', 'green')}`),
  )}
</ol>
</div>
</section>`;
};

interface Form {
  title: string;
  /** What it encrypts here. Whoever decrypts it on the other side gets the same. */
  message: string;
  language?: string;
  encrypt: string;
  decrypt: string;
}

const FORMS: Form[] = [
  { title: 'Browser', message: MESSAGE, encrypt: '', decrypt: '' },
  { title: 'Terminal', message: 'Secret message', language: 'bash', encrypt: '# With the public key of the other one\nxipher encrypt text -k "XPK_..." -t "Secret message"', decrypt: '# With your own secret key or password\nxipher decrypt text -c "XCT_..."' },
  {
    title: 'GitHub',
    message: 'report.pdf',
    language: 'yaml',
    encrypt: '- uses: shibme/xipher@v2\n- run: xipher encrypt file -k "XPK_..." -f report.pdf',
    decrypt: '- uses: shibme/xipher@v2\n- run: xipher decrypt file -f report.pdf.xipher\n  env:\n    XIPHER_SECRET: ${{ secrets.XIPHER_SECRET }}',
  },
  { title: 'Go', message: 'Hello, World!', language: 'go', encrypt: 'ciphertext, err := publicKey.Encrypt([]byte("Hello, World!"), true, true)', decrypt: 'plaintext, err := secretKey.Decrypt(ciphertext)' },
  { title: 'Rust', message: 'Hello, World!', language: 'rust', encrypt: 'let ciphertext = public_key.encrypt(b"Hello, World!", true, true)?;', decrypt: 'let plaintext = secret_key.decrypt(&ciphertext)?;' },
  { title: 'JavaScript', message: 'Hello, World!', language: 'javascript', encrypt: 'const sealed = await xipherEncryptStr(pub.result, "Hello, World!");', decrypt: 'const opened = await xipherDecryptStr(secret.result, sealed.result);' },
  { title: 'C', message: 'Hello, World!', language: 'c', encrypt: 'XipherEncryptData(public, "Hello, World!", &sealed, &sealed_len, &error, &error_len);', decrypt: 'XipherDecryptData(secret, sealed, &opened, &opened_len, &error, &error_len);' },
];

/** Nobody remembers this page when the documentation changes. So every line has to be there as well. */
function checkSamples(sections: Section[]): void {
  const bare = (line: string): string => line.trim().replace(/^- /, '').replace(/^run: /, '');
  const known = sections.flatMap(({ codes }) => codes.flatMap(({ text }) => text.split('\n').map(bare)));
  for (const { language, encrypt, decrypt } of FORMS) {
    for (const line of language ? `${encrypt}\n${decrypt}`.split('\n').map(bare) : []) {
      if (!line.startsWith('# ') && !known.some((other) => other === line || other.startsWith(`${line} `))) throw new Error(`The documentation doesn’t know this line of the start page: ${line}`);
    }
  }
}

function everywhere(document: Document, link: Link): Html {
  const sections = flatten(document.parts);
  checkSamples(sections);

  const side = (name: 'encrypt' | 'decrypt', title: string, first: number): Html => {
    const isFirst = name === 'encrypt';
    const items = FORMS.map((form) => ({
      title: form.title,
      body: form.language
        ? codeBlock(form[name], form.language)
        : html`<div class="mini-body"><strong>${isFirst ? 'Write a secret' : 'A secret for you'}</strong><p class="mini-field paper"${!isFirst && raw(' data-opened')}>${MESSAGE}</p>${isFirst ? press('lock', 'Encrypt') : press('lock', 'Decrypt', 'Decrypted', 'green')}</div>`,
    }));
    const result = isFirst ? html`${icon('lock')}<code data-sealed>${SEALED}</code>` : html`${icon('check')}<span data-opened>${FORMS[0]!.message}</span>`;
    return html`<div class="pair-side ${name}" data-side="${name}"><h3>${title}</h3><div class="window">${tabs(name, items, title, first)}<p class="pair-result" aria-hidden="true">${result}</p></div></div>`;
  };

  const installers = sections.find(({ id }) => id === 'cli-install')?.codes ?? [];
  const names = ['Homebrew', 'Linux and macOS', 'Windows', 'Docker'];
  const install = names.map((title) => {
    // The first command is for the latest version, and nobody needs more here.
    const code = installers.find(({ text, lang }) => ({ Homebrew: /^brew /m, 'Linux and macOS': /^curl /m, Windows: /^irm /m, Docker: /^docker /m })[title]!.test(text) && lang);
    const command = code?.text.split('\n').find((line) => line && !line.startsWith('#'));
    if (!command) throw new Error(`The documentation doesn’t say how to install the command line with ${title}`);
    return { title, body: codeBlock(command, code!.lang) };
  });

  return html`<section class="band" id="everywhere" data-spy>
${head(html`Encrypt here. <em>Decrypt there.</em>`, 'Browser, terminal, pipeline or your own code: they all speak the same format. Whatever one of them encrypts, every other one can decrypt.')}
<div class="pair" data-pair data-messages="${JSON.stringify(FORMS.map(({ message }) => message))}" data-enter>
${side('encrypt', 'Encrypt with', 0)}
<div class="pair-way">${tube(SEALED)}<button type="button" class="pair-gate" data-shuffle aria-label="Show another pair" title="Another pair">${logo('gate')}</button></div>
${side('decrypt', 'Decrypt with', 1)}
</div>
<div class="get glass" id="install" data-enter><div><h3>${icon('terminal')}Get the command line</h3><p>One program, and nothing else to install. ${more('More ways', link('docs/#cli-install'))}</p></div>${tabs('install', install, 'How do you want to install it?')}</div>
</section>`;
}

/** The lines of a finger: arches inside of arches, with gaps where the skin has some. */
function fingerprint(): Html {
  const arch = (index: number): string => {
    const radius = 5 + index * 5.6;
    const [left, right] = [60 - radius, 60 + radius];
    const top = 60 - index * 0.9;
    const lean = 3 + index * 0.7;
    const points = [`M${(left - lean).toFixed(1)} 140`, `Q${left.toFixed(1)} ${(top + 34).toFixed(1)} ${left.toFixed(1)} ${top.toFixed(1)}`, `A${radius.toFixed(1)} ${(radius * 1.08).toFixed(1)} 0 0 1 ${right.toFixed(1)} ${top.toFixed(1)}`, `Q${right.toFixed(1)} ${(top + 34).toFixed(1)} ${(right + lean).toFixed(1)} 140`];
    const gaps = [31 + index * 9, 5, 22 + ((index * 23) % 40), 5, 47 + ((index * 31) % 30), 5];
    return `<path d="${points.join('')}" stroke-dasharray="${gaps.join(' ')}" stroke-dashoffset="${index * 17}"/>`;
  };
  return html`<svg class="finger" viewBox="0 0 120 140" aria-hidden="true"><defs><linearGradient id="finger-light" gradientUnits="userSpaceOnUse" x1="14" y1="10" x2="106" y2="130"><stop offset=".1" stop-color="#00ddff"/><stop offset=".85" stop-color="#0044ff"/></linearGradient><clipPath id="finger-shape"><ellipse cx="60" cy="69" rx="46" ry="60"/></clipPath><g id="finger-lines">${raw([0, 1, 2, 3, 4, 5, 6, 7, 8].map(arch).join(''))}</g></defs>
<g clip-path="url(#finger-shape)"><use href="#finger-lines" class="finger-skin"/><g class="finger-seen"><use href="#finger-lines"/></g></g></svg>`;
}

const features = (link: Link): Html => {
  const tile = (kind: string, title: string, text: Html | string, picture: Html, next?: Html): Html =>
    html`<article class="card spot tile ${kind}" data-tile="${kind}" data-enter><div class="tile-picture"${kind !== 'network' && raw(' aria-hidden="true"')}>${picture}</div><div class="tile-words"><h3>${title}</h3><p>${text}</p>${next && html`<p>${next}</p>`}</div></article>`;
  /** Pieces of a file, on three lanes. They all move to the right. */
  const lanes = (kind: string): Html => html`<svg class="belt-lanes ${kind}">${[12, 31, 50].map((y) => html`<line x1="-20" x2="110%" y1="${y}" y2="${y}"/>`)}</svg>`;
  return html`<section class="band" id="easy">
${head(html`Easy enough for <em>every day.</em>`, 'Nobody should have to know anything about cryptography just to send a password.')}
<div class="tiles">
${tile('passkey', 'Your fingerprint is enough', 'With a passkey, your device calculates your key whenever you unlock it. It is always the same one, and it is never stored in the browser.', html`${fingerprint()}<span class="scan"></span>`, more('Passkeys', link('docs/#web-passkeys')))}
${tile(
    'files',
    'Files of any size',
    'Drop a file onto the page. Xipher encrypts it piece by piece, so in most browsers it can even be larger than the memory of your device.',
    html`<div class="belt"><span class="belt-name">${icon('file')}holiday.mov</span>${lanes('plain')}<span class="belt-gate">${logo('belt')}</span>${lanes('sealed')}<span class="belt-name cipher">${icon('lock')}holiday.mov.xipher</span></div>`,
    more('Files', link('docs/#web-files')),
  )}
${tile(
    'domain',
    'Your domain is your address',
    'Publish your key on your website. Then others only have to know its name, and they know that it is yours.',
    html`<p class="chip">${icon('globe')}<b>alice.example.com</b></p><p class="chip cipher"><span class="badge">A</span><b data-scramble="XPK_AAAAFYLBTLNO3Y73">XPK_AAAAFYLBTLNO3Y73</b></p>`,
    more('Key references', link('docs/#keyref-overview')),
  )}
${tile(
    'terminal',
    'The terminal asks your browser',
    html`With <code class="keep">--web-auth</code>, the command line gets your key from there. You compare a code and press Approve.`,
    html`<p class="chip">${icon('terminal')}<b data-scramble="b2a0 494e 0418 2545">b2a0 494e 0418 2545</b></p><p class="chip">${icon('browser')}<b data-scramble="b2a0 494e 0418 2545">b2a0 494e 0418 2545</b>${icon('check', 'same')}</p>`,
    more('In the terminal', link('docs/#cli-webauth')),
  )}
${tile(
    'network',
    'Switch off your network',
    'Go on, try it. Since your first visit, the app is on your device, and it doesn’t send anything anyway.',
    html`<p class="online" data-online role="status"><span class="online-icon">${icon('wifi')}${icon('offline')}</span><b><span data-when-on>You are online</span><span data-when-off>You are offline. It still works.</span></b></p>`,
  )}
</div>
</section>`;
};

const security = (link: Link): Html => {
  const method = (side: 'left' | 'right', name: string, text: string): Html =>
    html`<div class="method ${side}"><h3>${name}</h3><p>${text}</p><button type="button" class="button" data-break="${side}" aria-pressed="false"><span>Break it</span></button></div>`;
  const point = (symbol: IconName, title: string, text: Html | string): Html => html`<li class="card spot" data-enter><span class="card-icon">${icon(symbol)}</span><h3>${title}</h3><p>${text}</p></li>`;
  return html`<section class="band" id="security" data-spy>
${head(html`An attacker has to <em>break both.</em>`, 'Two methods protect what others encrypt for you, and they have nothing in common. So there is still one left if somebody ever breaks the other one.')}
<div class="both glass" data-both data-enter>
${method('left', 'X25519', 'Proven for many years. Most secure connections on the web use it, too.')}
<div class="both-middle"><div class="both-logo" aria-hidden="true">${logo('both')}</div><p class="both-message" aria-hidden="true">${icon('lock')}<code data-both-text="${MESSAGE}">${SEALED.slice(0, MESSAGE.length)}</code></p><p class="both-state" role="status" data-both-state data-none="Nobody else can read your message." data-one="One is broken. Your message is still safe." data-all="Only now could somebody else read it.">Nobody else can read your message.</p></div>
${method('right', 'ML-KEM-1024', 'The new standard that also withstands quantum computers (FIPS 203).')}
</div>
<ul class="cards three points">
${point('shield', 'It stays on your device', 'Your texts, your files and your key never leave the browser. No server has them, so none can lose them or be forced to hand them over.')}
${point('eye', 'You can watch it', 'The browser only lets this page talk to its own website. Open the network tools and see for yourself: nothing goes out while you encrypt.')}
${point('code', 'You don’t have to trust us', html`The code is open, and the app is a folder with files. Read it, build it, or <a class="link" href="${link('docs/#selfhost')}">host your own copy</a>.`)}
</ul>
<div class="limits" data-enter><div><h3>What Xipher can’t do for you</h3><p>No encryption can do everything, and it is better to know that before. Besides, this project is still experimental.</p><p>${more('Read the details', link('docs/#limits'))}</p></div>
<ul>${[
    'It can’t make a weak password strong.',
    'It can’t bring back a lost key.',
    'It doesn’t tell you who wrote a message, or whose link you have.',
    'It doesn’t hide that you exchange something.',
  ].map((text) => html`<li>${icon('close')}<span>${text}</span></li>`)}</ul></div>
</section>`;
};

const organizations = (link: Link): Html => {
  const row = (symbol: IconName, name: string, kind: string, key: string): Html => html`<li><span class="badge">${icon(symbol)}</span><span><b>${name}</b><small>${kind}</small></span><code data-scramble="${key}">${key}</code></li>`;
  return html`<section class="band" id="organizations">
<div class="company glass" data-tile="company" data-enter><div><h2>A key for everybody in your <em>organization.</em></h2><p>Xipher KMS runs on your own servers. People sign in the way they always do and get their key. You drop in one seed, and all keys are calculated from it, so there is no database that could leak.</p><div class="actions"><a class="button primary" href="${link('xkms/')}">For organizations${icon('arrow')}</a></div></div>
<ul aria-hidden="true">${row('person', 'alice@example.com', 'Person', 'XPK_AAAAFYCGXH3T')}${row('people', 'platform', 'Group', 'XPK_AAAAEPRIQ7LK')}${row('gear', 'payments', 'Service', 'XPK_AAAAFPVI2MZD')}</ul></div>
</section>`;
};

/** The questions come from the documentation, and so do the links in their answers. */
const questionsIn = (document: Document, link: Link): { question: string; answer: string }[] =>
  (document.parts.find(({ id }) => id === 'faq')?.children ?? []).map(({ title, body }) => ({ question: title, answer: body.value.trim().replaceAll('href="#', `href="${link('docs/')}#`) }));

const questions = (document: Document, link: Link): Html => html`<section class="band ask" id="questions">
${head(html`Any questions?`, html`Here are the most important answers. For everything else, there is the <a class="link" href="${link('docs/')}">documentation</a>.`)}
<div class="questions" data-enter>${questionsIn(document, link).map(({ question, answer }) => html`<details name="questions"><summary><span>${question}</span>${icon('plus')}</summary><div class="answer">${raw(answer)}</div></details>`)}</div>
</section>`;

/** Everything below the app. Whoever opens the link of somebody else doesn't get to see it, because they have something to do. */
export const story = (document: Document, link: Link): Html => html`<div class="story" data-story>
${how()}
${everywhere(document, link)}
${features(link)}
${security(link)}
${organizations(link)}
${questions(document, link)}
<section class="closing">
<canvas class="stream" data-stream="quiet" aria-hidden="true"></canvas>
<div class="emblem" data-emblem aria-hidden="true"><div>${logo('closing')}</div></div>
<div data-words><h2>Ready when <em>you are.</em></h2><p class="lead">No account, no installation. All it takes is a key.</p></div>
<div class="actions"><a class="button primary large" href="#start">${icon('up')}Get your link</a><a class="button large" href="${link('docs/')}">Read the documentation</a></div>
</section>
</div>`;

/** For search engines: the same questions, as facts. */
export const questionFacts = (document: Document, link: Link): object => ({
  '@type': 'FAQPage',
  '@id': `${site.url()}#questions`,
  mainEntity: questionsIn(document, link).map(({ question, answer }) => ({ '@type': 'Question', name: question, acceptedAnswer: { '@type': 'Answer', text: plain(answer) } })),
});
