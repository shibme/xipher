import { html, raw, type Html } from '../html.ts';
import { icon, logo, type IconName } from '../icons.ts';
import type { Link } from '../site.ts';

/** How long a browser may keep a key, in the words of the app. The app itself never keeps one longer than seven days. */
const TIMES: [milliseconds: number, label: string][] = [
  [0, 'In this tab only'],
  [3_600_000, '1 hour'],
  [86_400_000, '1 day'],
  [604_800_000, '7 days'],
];

const keep = (name: string): Html => html`<fieldset class="keep-for"><legend>Keep it in this browser</legend><div class="segments">${TIMES.map(([time, label]) => html`<input type="radio" name="${name}" id="${name}-${time}" value="${time}"${time === 86_400_000 && raw(' checked')}><label for="${name}-${time}">${label}</label>`)}</div><p class="hint">The time starts again with every visit. You can make it shorter later on.</p></fieldset>`;

const replaces = (): Html => html`<p class="note amber" data-replaces hidden>${icon('warning')}<span>This replaces the key that you use now. Whatever was encrypted for that one can’t be read with the new one, and your link changes.</span></p>`;

const choice = (page: string, symbol: IconName, title: string, text: string): Html =>
  html`<button type="button" class="choice spot" data-go="${page}"><span class="choice-icon">${icon(symbol)}</span><span class="choice-text"><strong>${title}</strong><small>${text}</small></span>${icon('arrow', 'choice-arrow')}</button>`;

const toggle = (id: string, label: Html | string, note?: Html | string): Html =>
  html`<div class="toggle"><input type="checkbox" id="${id}" role="switch"><label for="${id}"><span>${label}</span>${note && html`<small>${note}</small>`}</label></div>`;

const keyDialog = (link: Link): Html => html`<dialog class="sheet" id="keys" aria-labelledby="keys-title">
<header class="sheet-head"><button type="button" class="tool-button" data-do="keys-back" aria-label="Back" hidden>${icon('back')}</button><h2 id="keys-title">Your key</h2><button type="button" class="tool-button" data-do="keys-close" aria-label="Close">${icon('close')}</button></header>
<div class="sheet-pages">
<section class="sheet-page" data-page="profile" hidden>
<div class="person"><span class="badge large" data-badge>${icon('person')}</span><div class="person-text">
<form class="person-name" data-name-form><input type="text" id="my-name" maxlength="64" placeholder="Add your name" aria-label="Your name" autocomplete="name" spellcheck="false"><span class="person-edit">${icon('pencil')}</span></form>
<p class="person-id" data-my-id hidden></p><p class="person-kind" data-my-kind></p></div></div>
<p class="hint" data-name-hint>Whoever opens your link sees this name. It is part of the link.</p>
<div class="row" data-my-time hidden><label for="my-time"><strong>Keep the key for</strong><small>Starts again with every visit. To get a longer time, set the key again.</small></label><span class="select"><select id="my-time"></select>${icon('chevron')}</span></div>
<div class="sheet-foot"><button type="button" class="button" data-go="choose">${icon('key')}Use another key</button><button type="button" class="button primary" data-do="keys-close">Done</button></div>
</section>
<section class="sheet-page" data-page="choose" hidden>
<p class="sheet-lead" data-why></p>
<div class="choices">
${choice('passkey', 'fingerprint', 'Passkey', 'Your fingerprint, your face or your PIN unlocks it. Nothing is stored in this browser.')}
${choice('password', 'password', 'Password', 'It works again in every browser and in the terminal, as long as you remember it.')}
${choice('secret', 'dice', 'Secret key', 'Let Xipher create a random one, or paste the one that you have.')}
${choice('provider', 'building', 'Credential provider', 'Your organization gives you a key when you sign in.')}
</div>
<p class="sheet-more">${icon('book')}<span>Not sure? <a href="${link('docs/#web-keys')}">Compare the four</a></span></p>
</section>
<section class="sheet-page" data-page="passkey" hidden>
<p class="sheet-lead">Your device creates the key anew each time that you unlock it, always the same one. It never leaves this tab, and nothing is stored.</p>
<form data-form="passkey"><div data-passkey-new><div class="field"><label for="passkey-name">Your name <small>optional</small></label><input type="text" id="passkey-name" maxlength="64" autocomplete="name" spellcheck="false"><p class="hint">Your new passkey gets this name, and whoever opens your link sees it.</p></div>
${replaces()}</div>
<p class="note" data-passkey-status role="status" hidden></p>
<div class="sheet-foot" data-passkey-new><button type="button" class="button" data-do="passkey-use">Use one that I have</button><button type="submit" class="button primary">${icon('fingerprint')}<span>Create a passkey</span></button></div>
<div class="sheet-foot" data-passkey-known hidden><button type="button" class="button" data-do="passkey-new">Take another one</button><button type="button" class="button primary" data-do="passkey-unlock">${icon('fingerprint')}<span>Unlock</span></button></div></form>
<p class="note amber" data-passkey-missing hidden>${icon('warning')}<span>This browser has no passkeys that Xipher can use. Take a password or a secret key instead.</span></p>
</section>
<section class="sheet-page" data-page="password" hidden>
<p class="sheet-lead">Xipher turns your password into a key. Nobody can bring it back if you forget it.</p>
<form data-form="password"><div class="field"><label for="password">Password</label><div class="field-box"><input type="password" id="password" autocomplete="new-password" spellcheck="false" minlength="8" required><button type="button" class="tool-button" data-do="reveal" aria-label="Show the password" aria-pressed="false">${icon('eye')}${icon('hide')}</button></div><p class="hint">Take at least 15 characters, such as four words that have nothing to do with each other. Whoever has your link can try to guess it.</p></div>
${keep('password-time')}
${replaces()}
<div class="sheet-foot"><p class="problem" role="alert"></p><button type="submit" class="button primary"><span>Use this password</span></button></div></form>
</section>
<section class="sheet-page" data-page="secret" hidden>
<p class="sheet-lead">Nobody can guess a secret key. But if you lose it, nobody can bring back what was encrypted for it.</p>
<form data-form="secret"><div class="field"><label for="secret">Secret key</label><div class="field-box"><input type="text" id="secret" class="mono" placeholder="XSK_…" autocomplete="off" autocapitalize="off" spellcheck="false" required><button type="button" class="tool-button copy" data-do="copy-secret" aria-label="Copy the secret key" hidden>${icon('copy')}${icon('check')}</button></div>
<p class="hint" data-secret-hint>Paste a key that starts with XSK_, or <button type="button" class="link" data-do="create-secret">${icon('dice')}create a random one</button></p></div>
${keep('secret-time')}
${replaces()}
<div class="sheet-foot"><p class="problem" role="alert"></p><button type="submit" class="button primary"><span>Use this key</span></button></div></form>
</section>
</div>
</dialog>`;

/** The code for credential providers fills this one. It finds its parts by these names. */
const consentDialog = (): Html => html`<dialog class="sheet consent" id="provider-modal" aria-labelledby="provider-modal-title">
<header class="sheet-head"><h2 id="provider-modal-title" tabindex="-1" autofocus></h2><button type="button" id="provider-modal-close" class="tool-button" aria-label="Close">${icon('close')}</button></header>
<div class="sheet-body">
<p id="provider-modal-message" class="sheet-lead"></p>
<div id="provider-modal-input-row" class="field" hidden><label for="provider-modal-input">Address of the provider</label><input type="text" id="provider-modal-input" inputmode="url" autocomplete="url" autocapitalize="off" spellcheck="false"><p id="provider-modal-input-hint" class="hint"></p></div>
<div id="provider-modal-detail" class="field-box" hidden><input type="text" id="provider-modal-detail-value" class="mono" readonly aria-label="Details"><button type="button" id="provider-modal-detail-copy" class="tool-button copy" aria-label="Copy">${icon('copy')}${icon('check')}</button></div>
<div id="provider-modal-toggle-row" class="toggle" hidden><input type="checkbox" id="provider-modal-toggle" role="switch"><label for="provider-modal-toggle"><span id="provider-modal-toggle-label"></span><small id="provider-modal-toggle-note"></small></label><a id="provider-modal-toggle-docs" class="tool-button" href="#content" hidden>${icon('info')}</a></div>
<div id="provider-modal-duration-row" class="field" hidden><label for="provider-modal-duration-value">Keep the key for</label><div class="field-box"><input type="number" id="provider-modal-duration-value" min="1" step="1" inputmode="numeric"><select id="provider-modal-duration-unit" aria-label="Unit"><option value="minutes">Minutes</option><option value="hours">Hours</option><option value="days">Days</option></select></div><p id="provider-modal-duration-hint" class="hint"></p></div>
</div>
<footer class="sheet-foot"><button type="button" id="provider-modal-cancel" class="button">Cancel</button><button type="button" id="provider-modal-confirm" class="app-button encrypt-button">Continue</button></footer>
</dialog>`;

/** Shown for a moment before the browser leaves for a credential provider. */
const leaveDialog = (): Html => html`<dialog class="sheet leave" id="leave" aria-labelledby="leave-title">
<div class="route" aria-hidden="true"><b>${logo('leave')}</b><i></i><b>${icon('building')}</b></div>
<h2 id="leave-title"></h2>
<p>Sign in there. Then you come back here with your key.</p>
<div class="sheet-foot"><button type="button" class="button" data-do="leave-cancel">Stay here</button><button type="button" class="button primary" data-do="leave-now"><span>Continue</span><svg class="countdown" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="9" pathLength="1"/></svg></button></div>
</dialog>`;

export const dialogs = (link: Link): Html => html`${keyDialog(link)}
${consentDialog()}
${leaveDialog()}
<div class="toasts" role="status" aria-live="polite"></div>`;

const receive = (link: Link): Html => html`<section class="panel" id="receive" role="tabpanel" aria-labelledby="tab-receive">
<div class="receive" data-receive="empty">
<p class="panel-title" id="link-label"><span data-when="empty">Your link starts with a key</span><span data-when="locked">Your passkey is locked</span><span data-when="ready">This is your link</span></p>
<p class="panel-text"><span data-when="empty">Whoever opens your link can write to you, and only your key can read it. You choose what kind of key that is.</span><span data-when="locked">Your link is made from it. Unlock it, and the link is here again.</span><span data-when="ready">Send it to somebody. What they encrypt with it can only be read with your key.</span></p>
<div class="link-box"><input type="text" id="my-link" readonly tabindex="-1" aria-labelledby="link-label" value="xipher.org/#XPK_"><span class="link-letters" aria-hidden="true"></span></div>
<div class="panel-actions"><button type="button" class="button primary large" data-when="empty" data-do="choose-key">${icon('key')}<span>Choose a key</span></button><button type="button" class="button primary large" data-when="locked" data-do="choose-key">${icon('fingerprint')}<span>Unlock</span></button><button type="button" class="button primary large copy" data-when="ready" data-do="copy-link">${icon('copy')}${icon('check')}<span>Copy link</span></button><button type="button" class="button large" data-when="ready" data-do="share-link" hidden>${icon('share')}<span>Share</span></button></div>
<div class="panel-foot" data-when="ready">${toggle('post-quantum', html`Post-quantum encryption`)}<a class="tool-button" href="${link('docs/#post-quantum')}" aria-label="What is post-quantum encryption?" title="What is this?">${icon('help')}</a></div>
</div>
</section>`;

const work = (): Html => html`<section class="panel" id="work" role="tabpanel" aria-labelledby="tab-work">
<form class="work" data-work novalidate>
<div class="paper" data-paper>
<textarea id="text" aria-label="Text to encrypt or decrypt" placeholder="Type or paste something, or drop a file" spellcheck="false" autocapitalize="sentences"></textarea>
<div class="veil" aria-hidden="true" hidden></div>
<div class="parcel" data-parcel hidden><div class="sheaf" aria-hidden="true"></div><div class="parcel-text"><strong data-file-name></strong><small data-file-note></small></div></div>
<div class="drop" aria-hidden="true">${icon('download')}<span>Let go to add the file</span></div>
<div class="progress-line" role="progressbar" aria-label="Progress" aria-valuemin="0" aria-valuemax="100" hidden><i></i></div>
</div>
<p class="work-note" data-note role="status"></p>
<div class="panel-actions"><button type="button" class="button" data-do="pick">${icon('file')}<span>Pick a file</span></button><button type="button" class="button" data-do="reset" hidden>${icon('refresh')}<span>Start over</span></button><button type="button" class="button" data-do="other-key" hidden>${icon('key')}<span>Use another key</span></button><button type="button" class="button" data-do="share-result" hidden>${icon('share')}<span>Share</span></button><button type="submit" class="button primary large copy" data-action disabled>${icon('lock')}${icon('copy')}${icon('check')}<span>Encrypt</span></button></div>
<input type="file" id="file" tabindex="-1" aria-hidden="true">
</form>
</section>`;

/** The app itself. The view depends on the link that somebody has opened, and `early.ts` finds out before anything shows. */
export const tool = (link: Link): Html => html`<div class="tool glass" data-tool>
<div class="tool-bar">
<div class="tool-tabs slide" role="tablist" aria-label="What do you want to do?" data-slide><button type="button" role="tab" id="tab-receive" aria-controls="receive" aria-selected="true">${icon('download')}Receive</button><button type="button" role="tab" id="tab-work" aria-controls="work" aria-selected="false" tabindex="-1">${icon('lock')}Encrypt or decrypt</button></div>
<p class="tool-title">${icon('lock')}Encrypted message</p>
<button type="button" class="me" data-do="profile" aria-label="Your key" hidden><span class="badge" data-badge>${icon('person')}</span><span class="me-name" data-me></span></button>
</div>
<div class="panels">
${receive(link)}
${work()}
</div>
<noscript><p class="note amber">${icon('warning')}<span>The app needs JavaScript, because it does all of its work in your browser. The <a href="${link('docs/#cli')}">command line</a> can do the same without it.</span></p></noscript>
</div>`;
