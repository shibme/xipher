import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { entriesOf, otherName, search } from '../src/client/match.ts';
import { parseDocument } from '../src/markdown.ts';
import { searchIndex } from '../src/pages/docs.ts';
import { docsWidgets } from '../src/widgets.ts';

const headings = searchIndex(parseDocument(readFileSync(new URL('../content/docs.md', import.meta.url), 'utf8'), docsWidgets));
const entries = entriesOf(headings);
const leadsTo = (answers: Record<string, string>): void => {
  for (const [typed, id] of Object.entries(answers)) assert.equal(search(entries, typed).entries[0]?.id, id, typed);
};

test('people find things under the names that they know', () => {
  leadsTo({
    'touch id': 'web-passkeys',
    FIDO: 'web-passkeys',
    SSO: 'xkms-overview',
    k8s: 'xkms-helm',
    revoke: 'xkms-limits',
    js: 'wasm',
    Python: 'lib-c',
    ci: 'action',
    pqc: 'post-quantum',
    'forgot password': 'what-if-i-lose-my-key',
    privacy: 'does-anything-go-to-a-server',
    update: 'cli-install',
  });
  for (const { id, also = [] } of headings)
    for (const name of also) {
      const found = search(entries, name).entries.slice(0, 5);
      assert.ok(found.some((entry) => entry.id === id), `"${name}" doesn't lead to #${id}`);
    }
});

test('names from the text itself come first', () => {
  leadsTo({ passkeys: 'web-passkeys', '--fetch': 'cli-encrypt', seed: 'xkms-seed', seed_fingerprint: 'xkms-config', kubernetes: 'xkms-helm', nonce: 'arch-format', limits: 'limits' });
});

test('a typo or half a word is no problem', () => {
  leadsTo({ passkee: 'web-passkeys', kuberntes: 'xkms-helm', pasword: 'web-keys', encrpyt: 'cli-encrypt', decript: 'cli-decrypt', homebrw: 'cli-install', passk: 'web-passkeys', kubr: 'xkms-helm' });
  assert.equal(search(entries, 'kuberntes').query, 'kubernetes');
});

test('a whole question works as well', () => {
  leadsTo({ 'where is my key stored': 'where-does-the-web-app-keep-my-key', 'how do i encrypt a file for somebody': 'cli-encrypt', 'what if i lose my key': 'what-if-i-lose-my-key' });
});

test('what isn’t there stays away', () => {
  for (const typed of ['gitlab', 'xyz', '.*', '((', '']) assert.deepEqual(search(entries, typed).entries, [], typed);
});

test('a result says which other name has led to it', () => {
  const why = (typed: string): string | undefined => {
    const answer = search(entries, typed);
    return otherName(answer.entries[0]!, answer);
  };
  assert.equal(why('fido'), 'FIDO2');
  assert.equal(why('c++'), 'C++');
  // This one is in the text, so everybody sees it there.
  assert.equal(why('touch id'), undefined);
});
