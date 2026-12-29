import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import { respond } from '../src/server.ts';
import { buildSite, hasModule } from './built.ts';
import { chrome, launch } from './chrome.ts';

// On a build server, nothing may be missing.
const missing = hasModule ? !chrome && 'There is no Chrome' : 'There is no WebAssembly module in web/wasm';
const READY = `document.querySelector('.receive').dataset.receive === 'ready' && document.querySelector('#my-link').value`;
const DONE = `document.querySelector('[data-work]').dataset.stage === 'done' && document.querySelector('#text').value`;

test('a secret gets from one person to another, and the app also works without a network', { skip: !process.env.CI && missing, timeout: 180_000 }, async () => {
  const { folder, remove } = buildSite();
  const server = createServer((request, response) => respond(folder, request, response));
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  // Browsers trust this name as much as an address with https.
  const start = `http://localhost:${(server.address() as AddressInfo).port}/`;
  const browser = await launch();
  try {
    const [alice, bob] = [await browser.stranger(), await browser.stranger()];

    await alice.open(start);
    assert.equal(await alice.read(`Object.keys(localStorage).filter((name) => /secret/i.test(name)).length`), 0, 'nobody gets a key without asking for it');
    await alice.click('[data-do=choose-key]');
    await alice.click('[data-go=password]');
    await alice.click('#password');
    await alice.type('correct horse battery staple');
    await alice.click('[data-form=password] [type=submit]');
    const link = await alice.until<string>(READY);
    assert.ok(link.startsWith(`${start}#XPK_`), link);

    await bob.open(link);
    await bob.click('#text');
    await bob.type('Meet me at seven. 🔑');
    await bob.click('[data-action]');
    const sealed = await bob.until<string>(DONE);
    assert.match(sealed, /^XCT_[A-Z2-7]+$/);

    await alice.click('#tab-work');
    await alice.click('#text');
    await alice.type(sealed);
    await alice.click('[data-action]');
    assert.equal(await alice.until(DONE), 'Meet me at seven. 🔑');
    assert.deepEqual([...alice.problems, ...bob.problems], []);

    // The key is still there, and everything else comes from the copy in the browser.
    await alice.until('navigator.serviceWorker.ready.then(({ active }) => active?.state === "activated")');
    server.close();
    server.closeAllConnections();
    await alice.open(`${start}docs/`);
    assert.equal(await alice.read(`document.querySelector('#quickstart') !== null`), true);
    await alice.open(start);
    assert.equal(await alice.until(READY), link);
    await alice.click('#tab-work');
    await alice.click('#text');
    await alice.type('For later');
    await alice.click('[data-action]');
    assert.ok((await alice.until<string>(DONE)).startsWith(`${start}#XCT_`));
  } finally {
    await browser.close();
    server.close();
    server.closeAllConnections();
    remove();
  }
});
