import assert from 'node:assert/strict';
import { test } from 'node:test';
import { initials, ownerName } from '../app/identity.ts';

const alice = { name: ' Alice Example', id: { type: 'user', value: 'alice@example.com' }, provider: 'https://xkms.example.com/login', managed: true, nameLocked: true };

test('a link names whoever can read the answers', () => {
  assert.equal(ownerName(alice), 'Alice Example');
  assert.equal(ownerName({ ...alice, id: null }), 'Alice Example');
  // Alice has signed in, but everybody in the group has this key.
  assert.equal(ownerName({ ...alice, id: { type: 'group', value: 'cloud-engineering' } }), 'cloud-engineering');
});

test('a name becomes one or two letters', () => {
  assert.deepEqual(['Alice Example', 'alice', 'Ada von Lovelace', ' ', '🦊 Fox'].map(initials), ['AE', 'A', 'AL', '', '🦊F']);
});
