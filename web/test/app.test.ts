import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { respond } from '../src/server.ts';
import { buildSite, hasModule } from './built.ts';
import { type Browser, chrome, launch, type Tab } from './chrome.ts';

// On a build server, nothing may be missing.
const missing = hasModule ? !chrome && 'There is no Chrome' : 'There is no WebAssembly module in web/wasm';
const READY = `document.querySelector('.receive').dataset.receive === 'ready' && document.querySelector('#my-link').value`;
const DONE = `document.querySelector('[data-work]').dataset.stage === 'done' && document.querySelector('#text').value`;

const options = { skip: !process.env.CI && missing, timeout: 180_000 };

/** Somebody visits the site with a real browser. */
async function visit(steps: (browser: Browser, start: string, stopServer: () => void) => Promise<void>): Promise<void> {
  const { folder, remove } = buildSite();
  const server = createServer((request, response) => respond(folder, request, response));
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const stop = (): void => {
    server.close();
    server.closeAllConnections();
  };
  const browser = await launch();
  try {
    // Browsers trust this name as much as an address with https.
    await steps(browser, `http://localhost:${(server.address() as AddressInfo).port}/`, stop);
  } finally {
    await browser.close();
    stop();
    remove();
  }
}

/** Uses a password as the key. Returns the link to share. */
async function setPassword(tab: Tab): Promise<string> {
  await tab.click('[data-do=choose-key]');
  await tab.click('[data-go=password]');
  await tab.click('#password');
  await tab.type('correct horse battery staple');
  await tab.click('[data-form=password] [type=submit]');
  return tab.until<string>(READY);
}

/** Down to the end, like somebody who only has a quick look. Nothing may stay hidden. */
async function skim(tab: Tab): Promise<void> {
  await tab.read(`(async () => {
    for (let y = 0; y < document.documentElement.scrollHeight; y += 260) {
      scrollTo({ top: y, behavior: 'instant' });
      await new Promise(requestAnimationFrame);
      await new Promise(requestAnimationFrame);
    }
  })()`);
  await tab.until(`!document.querySelector('.story .waiting')`);
}

test('a secret gets from one person to another, and the app also works without a network', options, () =>
  visit(async (browser, start, stopServer) => {
    const [alice, bob] = [await browser.stranger(), await browser.stranger()];

    await alice.open(start);
    assert.equal(await alice.read(`Object.keys(localStorage).filter((name) => /secret/i.test(name)).length`), 0, 'nobody gets a key without asking for it');
    const link = await setPassword(alice);
    assert.ok(link.startsWith(`${start}#XPK_`), link);

    await bob.open(link);
    await bob.click('#text');
    await bob.type('Meet me at seven. 🔑');
    await bob.click('[data-action]');
    const reply = await bob.until<string>(DONE);
    assert.match(reply.replace(start, ''), /^#XCT_[A-Z2-7]+$/);
    assert.equal(await bob.read(`document.querySelector('[data-action] span').textContent`), 'Copy link');

    // It opens itself.
    await alice.open(reply);
    assert.equal(await alice.until(DONE), 'Meet me at seven. 🔑');

    // No program takes a link of any length.
    await bob.click('[data-do=reset]');
    await bob.click('#text');
    await bob.type(randomBytes(60_000).toString('base64'));
    await bob.click('[data-action]');
    assert.match(await bob.until<string>(DONE), /^XCT_[A-Z2-7]+$/);
    assert.deepEqual([...alice.problems, ...bob.problems], []);

    // The key is still there, and everything else comes from the copy in the browser.
    await alice.until('navigator.serviceWorker.ready.then(({ active }) => active?.state === "activated")');
    stopServer();
    await alice.open(`${start}docs/`);
    assert.equal(await alice.read(`document.querySelector('#quickstart') !== null`), true);
    await alice.open(start);
    assert.equal(await alice.until(READY), link);
    await alice.click('#tab-work');
    await alice.click('#text');
    await alice.type('For later');
    await alice.click('[data-action]');
    assert.ok((await alice.until<string>(DONE)).startsWith(`${start}#XCT_`));
  }),
);

test('whoever pastes a link can write to its owner', options, () =>
  visit(async (browser, start) => {
    const [alice, bob] = [await browser.stranger(), await browser.stranger()];
    await alice.open(start);
    const own = await setPassword(alice);
    const link = own.replace('#', '?xn=Alice#');
    const label = `document.querySelector('[data-action] span').textContent`;
    const paste = async (text: string): Promise<void> => {
      await bob.click('#tab-work');
      await bob.click('#text');
      await bob.type(text);
    };

    await bob.open(start);
    await paste('Hello');
    assert.equal(await bob.read(label), 'Encrypt');
    assert.match(await bob.read(`document.querySelector('[data-note]').textContent`), /open their link or paste it here\.$/);
    await bob.open(`${start}docs/`);
    await bob.open(start);
    await paste(`${link.slice(0, 80)}\n${link.slice(80)}\n`);
    assert.equal(await bob.read(label), 'Write to Alice');
    await bob.until(`document.querySelector('[data-note]').textContent.startsWith('This is the link of Alice.')`);
    assert.equal(await bob.read('location.href'), start, 'nothing happens on its own');

    await bob.click('[data-action]');
    await bob.until(`location.href === ${JSON.stringify(link)} && document.title === 'Write to Alice · Xipher'`);
    assert.equal(await bob.until(`document.readyState === 'complete' && document.querySelector('[data-receiver]').textContent`), 'Alice');
    assert.equal(await bob.read(`document.querySelector('#text').value`), '');

    // From here on, a link is a message like every other.
    await bob.click('#text');
    await bob.type(link);
    assert.equal(await bob.read(label), 'Encrypt');
    await bob.click('[data-action]');
    await alice.open(await bob.until<string>(DONE));
    assert.equal(await alice.until(DONE), link);

    // Without a name, only the part after the # changes.
    await bob.open(start);
    await paste(own);
    assert.equal(await bob.read(label), 'Write to them');
    await bob.click('[data-action]');
    await bob.until(`location.href === ${JSON.stringify(own)} && document.title === 'Write a secret · Xipher'`);
    assert.deepEqual([...alice.problems, ...bob.problems], []);
  }),
);

test('the app warns about a weak password, but keeps nobody out', options, () =>
  visit(async (browser, start) => {
    const alice = await browser.stranger();
    const button = '[data-form=password] [type=submit]';
    const label = `document.querySelector('${button} span').textContent`;
    const problem = `document.querySelector('[data-form=password] .problem').textContent`;
    const hasKey = `document.querySelector('.receive').dataset.receive === 'ready'`;
    const open = async (): Promise<void> => {
      await alice.click('[data-go=password]');
      await alice.click('#password');
    };
    await alice.open(start);
    await alice.click('[data-do=choose-key]');
    await open();
    await alice.type('Summer2026');
    await alice.click(button);
    assert.match(await alice.until(problem), /at least 15 characters/);
    assert.equal(await alice.read(label), 'Use it anyway');

    // Another password is another question.
    await alice.read(`document.querySelector('#password').focus()`);
    await alice.type('!');
    assert.deepEqual([await alice.read(label), await alice.read(problem)], ['Use this password', '']);
    await alice.click(button);
    assert.match(await alice.until(problem), /common words/);
    assert.equal(await alice.read(hasKey), false);
    await alice.click(button);
    const link = await alice.until<string>(READY);

    // Whoever uses it already doesn't have to hear it again.
    await alice.until(`!document.querySelector('dialog[open]')`);
    await alice.click('[data-do=profile]');
    await alice.click('[data-go=choose]');
    await open();
    assert.deepEqual([await alice.read(label), await alice.read(problem)], ['Use this password', '']);
    await alice.type('Summer2026!');
    await alice.click(button);
    await alice.until(`!document.querySelector('dialog[open]')`);
    assert.equal(await alice.until(READY), link);

    // Fewer than 8 characters are never enough.
    await alice.click('[data-do=profile]');
    await alice.click('[data-go=choose]');
    await open();
    await alice.type('hunter2');
    for (const _ of [1, 2]) await alice.click(button);
    assert.equal(await alice.read(`document.querySelector('#keys').open && ${label}`), 'Use this password');
    assert.deepEqual(alice.problems, []);
  }),
);

/**
 * Takes the place of the passkeys of the browser, because nobody can touch a sensor here. `asked` lists the passkeys that
 * the page has asked for each time. If it leaves the choice to the browser, somebody closes the prompt.
 */
const PASSKEYS = `(() => {
  window.asked = [];
  const use = async (rawId) => {
    const first = await crypto.subtle.digest('SHA-256', rawId);
    return { rawId, authenticatorAttachment: 'platform', getClientExtensionResults: () => ({ prf: { results: { first } } }) };
  };
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
  navigator.credentials.create = ({ publicKey }) => use(new TextEncoder().encode(publicKey.user.name));
  navigator.credentials.get = async ({ publicKey: { allowCredentials } }) => {
    asked.push(allowCredentials.map(({ id, transports }) => [new TextDecoder().decode(id), ...transports]));
    if (allowCredentials.length) return use(allowCredentials[0].id);
    throw new DOMException('Closed', 'NotAllowedError');
  };
})()`;

test('a passkey unlocks the same key again, and nobody has to choose it from a list', options, () =>
  visit(async (browser, start) => {
    const alice = await browser.stranger();
    const convert = async (text: string): Promise<string> => {
      await alice.click('#tab-work');
      await alice.click('#text');
      await alice.type(text);
      await alice.click('[data-action]');
      return alice.until(DONE);
    };
    await alice.open(start);
    await alice.read(PASSKEYS);
    await alice.click('[data-do=choose-key]');
    await alice.click('[data-go=passkey]');
    await alice.click('#passkey-name');
    await alice.type('Alice');
    await alice.click('[data-form=passkey] [type=submit]');
    const link = await alice.until<string>(READY);
    const sealed = await convert('For later');

    // The link is still there, but the key is gone until the passkey unlocks it.
    await alice.open(`${start}docs/`);
    await alice.open(start);
    await alice.read(PASSKEYS);
    assert.equal(await alice.until(READY), link);
    assert.deepEqual(await alice.read('asked'), []);
    assert.equal(await convert(sealed), 'For later');
    assert.deepEqual(await alice.read('asked'), [[['Alice', 'internal']]]);

    // Whoever wants another one can still see all of them.
    await alice.open(`${start}docs/`);
    await alice.open(start);
    await alice.read(PASSKEYS);
    await alice.click('[data-do=profile]');
    await alice.click('[data-go=choose]');
    await alice.click('[data-go=passkey]');
    await alice.click('[data-do=passkey-new]');
    const status = `document.querySelector('[data-passkey-status]').textContent`;
    await alice.click('[data-do=passkey-use]');
    await alice.until(`${status}.endsWith('create it.')`);
    assert.doesNotMatch(await alice.read(status), /Safari/);
    await alice.read(`void Object.defineProperty(navigator, 'vendor', { value: 'Apple Computer, Inc.' })`);
    await alice.click('[data-do=passkey-use]');
    await alice.until(`${status}.includes('If Safari did nothing')`);
    assert.deepEqual(await alice.read('asked'), [[], []]);
    assert.deepEqual(alice.problems, []);
  }),
);

test('the start page has something to tell, but not to people who have something to do', options, () =>
  visit(async (browser, start) => {
    const alice = await browser.stranger();
    const isThere = `document.querySelector('.story').checkVisibility()`;
    await alice.open(`${start}#XCT_AEAQGNJ4ZAWIGFONJGSJIENSZRFSIQBJUGVE5M6UAFZHKZSWHE6WH7XTOBV2V5XNUXE2WHIJJGFSRFG`);
    assert.equal(await alice.read(isThere), false);
    await alice.open(start);
    assert.equal(await alice.read(isThere), true);

    // Every scene has to end.
    await alice.until(`document.querySelector('.how.telling')`);
    await skim(alice);
    await alice.until(`document.querySelector('[data-how-read]').innerText.replace(/\\s+/g, ' ').trim() === 'The code for the door is 4711.'`);

    const state = `document.querySelector('[data-both-state]').textContent`;
    await alice.read(`document.querySelector('#security').scrollIntoView({ behavior: 'instant' })`);
    await alice.click('[data-break=left]');
    assert.match(await alice.read(state), /still safe/);
    await alice.click('[data-break=right]');
    assert.match(await alice.read(state), /^Only now/);
    await alice.until(`document.querySelector('[data-both-text]').textContent === 'The code for the door is 4711.'`);

    // The links in the header stay on this page, and the last button leads back to the app.
    await alice.click('.top nav a[href="#how"]');
    await alice.until(`document.querySelector('.top nav [aria-current]')?.textContent === 'How it works'`);
    await alice.read(`document.querySelector('.closing').scrollIntoView({ behavior: 'instant' })`);
    await alice.click('.closing a[href="#start"]');
    await alice.until('scrollY === 0');
    await setPassword(alice);
    assert.deepEqual(alice.problems, []);
  }),
);

test('the page for organizations shows which key belongs to whom', options, () =>
  visit(async (browser, start) => {
    const alice = await browser.stranger();
    const link = `[...document.querySelectorAll('[data-link]')].find((element) => element.checkVisibility())?.textContent`;
    await alice.open(`${start}xkms/`);
    await alice.until(`!document.querySelector('.telling') && /^xipher.org\\/\\?xn=Alice#XPK_[A-Z2-7]+$/.test(${link})`);
    await alice.click('label[for=identity-2]');
    await alice.until(`!document.querySelector('.telling') && /^xipher.org\\/\\?xn=cloud-engineering#XPK_[A-Z2-7]+$/.test(${link})`);
    await skim(alice);
    await alice.read(`document.querySelector('.seed').scrollIntoView({ block: 'center', behavior: 'instant' })`);
    await alice.click('label[for=seed-source-3]');
    await alice.until(`!document.querySelector('.seed:is(.empty, .filled, .kept)')`);
    assert.equal(await alice.read(`document.querySelector('.seed input:checked').id`), 'seed-source-3');
    assert.deepEqual(alice.problems, []);
  }),
);

test('every page fits on the smallest phones', options, () =>
  visit(async (browser, start) => {
    const alice = await browser.stranger();
    await alice.open(start);
    // Whoever has a key sees more than all the others.
    await setPassword(alice);
    await alice.shrink(320);
    for (const page of ['', 'docs/', 'xkms/', 'web-auth/', 'xipher/', '404.html']) {
      await alice.open(start + page);
      if (!page) await alice.until(READY);
      assert.equal(await alice.read('document.documentElement.scrollWidth - document.documentElement.clientWidth'), 0, `/${page} is too wide`);
    }
    assert.deepEqual(alice.problems, []);
  }),
);

test('a file becomes a download if somebody closes the dialog for saving', options, () =>
  visit(async (browser, start) => {
    const downloads = mkdtempSync(join(tmpdir(), 'xipher-downloads-'));
    try {
      const alice = await browser.stranger(downloads);
      await alice.open(start);
      await setPassword(alice);
      await alice.click('#tab-work');
      // Nobody can use a real dialog here. This one gets closed right away.
      await alice.read(`void (window.showSaveFilePicker = () => Promise.reject(new DOMException('Closed', 'AbortError')))`);

      /** Drops a file on the page, and waits for the download. */
      const convert = async (name: string, content: Buffer, result: string): Promise<Buffer> => {
        await alice.read(`(() => {
          const data = new DataTransfer();
          data.items.add(new File([Uint8Array.from(atob('${content.toString('base64')}'), (letter) => letter.charCodeAt(0))], '${name}'));
          document.body.dispatchEvent(new DragEvent('drop', { dataTransfer: data, bubbles: true, cancelable: true }));
        })()`);
        await alice.click('[data-action]');
        await alice.until(`document.querySelector('[data-work]').dataset.stage === 'done'`);
        assert.match(await alice.read('document.querySelector("[data-note]").textContent'), /in your downloads/);
        for (let tries = 0; !existsSync(join(downloads, result)) && tries < 200; tries++) await sleep(50);
        await alice.click('[data-do=reset]');
        return readFileSync(join(downloads, result));
      };
      const letter = Buffer.from('Meet me at seven. 🔑\n'.repeat(10_000));
      const sealed = await convert('letter.txt', letter, 'letter.txt.xipher');
      assert.ok(sealed.length > letter.length && !sealed.includes('Meet me'));
      assert.deepEqual(await convert('letter.txt.xipher', sealed, 'letter.txt'), letter);
      assert.deepEqual(alice.problems, []);
    } finally {
      rmSync(downloads, { recursive: true, force: true });
    }
  }),
);

test('no other website can start a download in the name of this one', options, () =>
  visit(async (browser, start) => {
    const alice = await browser.stranger();
    /** Asks for the address of a new download, like the app, but from a page of the given site. */
    const askFrom = async (site: string): Promise<void> => {
      await alice.open(site);
      await alice.read(`navigator.serviceWorker.register('lib/StreamSaver/sw.js', { scope: 'lib/StreamSaver/' }).then(() => undefined)`);
      await alice.read(`new Promise((resolve) => {
        // The new window says when it is there.
        addEventListener('message', resolve, { once: true });
        open('${start}lib/StreamSaver/mitm.html');
      }).then(({ source }) => {
        const { port1, port2 } = new MessageChannel();
        port1.onmessage = ({ data }) => (window.answer = data.download);
        source.postMessage({ pathname: 'Xipher.pkg', headers: {} }, '*', [port2]);
      })`);
    };
    await askFrom(start);
    assert.match(await alice.until<string>('window.answer'), /\/lib\/StreamSaver\/.+\/Xipher\.pkg$/);
    // It is the same server, but for the browser this name belongs to another website.
    await askFrom(start.replace('localhost', '127.0.0.1'));
    await sleep(2000);
    assert.equal(await alice.read('window.answer'), undefined);
    assert.deepEqual(alice.problems, []);
  }),
);
