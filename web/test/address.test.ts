import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isCiphertext, joinLines, readAddress, readRecipient } from '../app/address.ts';
import { places, readPublished } from '../app/lookup.ts';

const open = (address: string): unknown => readAddress(new URL(address, 'https://xipher.org/'));
const self = { view: 'self', problem: undefined };

test('links from all versions still open the right view', () => {
  // Written by the app and by the command line
  assert.deepEqual(open('/#XPK_ABC'), { view: 'send', key: 'XPK_ABC', name: '' });
  assert.deepEqual(open('/?xn=Alice%20Example#XPK_ABC'), { view: 'send', key: 'XPK_ABC', name: 'Alice Example' });
  assert.deepEqual(open('/#XCT_ABC'), { view: 'open', ciphertext: 'XCT_ABC' });
  // Older ones
  assert.deepEqual(open('/?xk=XPK_ABC&xn=Alice'), { view: 'send', key: 'XPK_ABC', name: 'Alice' });
  assert.deepEqual(open('/?xt=XCT_ABC'), { view: 'open', ciphertext: 'XCT_ABC' });
  // The key is on another website
  for (const address of ['/#alice.com', '/?xk=alice.com', '/?xk=https%3A%2F%2Falice.com']) assert.deepEqual(open(address), { view: 'resolve', address: 'https://alice.com' }, address);
  assert.deepEqual(open('/#alice.com/keys/work'), { view: 'resolve', address: 'https://alice.com/keys/work' });
  assert.deepEqual(open('/#localhost:8080'), { view: 'resolve', address: 'http://localhost:8080' });
  // On the way back from that, or from a credential provider
  assert.deepEqual(open('/?xe=network'), { view: 'self', problem: 'network' });
  for (const address of ['/', '/#start', '/#xck=XCT_ABC', '/?provider=https%3A%2F%2Fsso.example.com']) assert.deepEqual(open(address), self, address);
});

test('a link can’t plant a secret key, or lead to an unsafe place', () => {
  for (const key of ['XSK_ABC', 'my password', 'http://alice.com', 'ftp://alice.com', 'javascript:alert(1)', 'file:///etc/passwd']) {
    assert.deepEqual(open(`/?xk=${encodeURIComponent(key)}`), self, key);
    assert.deepEqual(open(`/#${key}`), self, key);
  }
});

test('a name from a link can’t disguise itself', () => {
  const name = (value: string): unknown => (open(`/?xn=${encodeURIComponent(value)}#XPK_ABC`) as { name: string }).name;
  assert.equal(name('  Bob\u0000\n '), 'Bob');
  assert.equal(name('\u202Egpj.ecilA\u2066'), 'gpj.ecilA');
  assert.equal(name('🔑'.repeat(100)), '🔑'.repeat(64));
});

test('ciphertext is recognized, with or without a link around it', () => {
  for (const text of ['XCT_ABC', '\n  XCT_ABC', 'https://xipher.org/#XCT_ABC', 'https://xipher.example.com/app/?xt=XCT_ABC', 'http://localhost:4382/#XCT_ABC\n']) assert.ok(isCiphertext(text), text);
  for (const text of ['', 'XCT', 'This is XCT_ABC', 'https://xipher.org/', 'https://xipher.org/#XPK_ABC', 'https://']) assert.ok(!isCiphertext(text), text);
  assert.equal(joinLines('XCT_AB\r\n CD\n'), 'XCT_ABCD');
});

test('whoever pastes a link can write to its owner', () => {
  const app = 'https://xipher.example.com/app/';
  const find = (text: string): unknown[] | undefined => {
    const found = readRecipient(text, app);
    if (!found) return undefined;
    assert.ok(found.link.startsWith(app), found.link);
    // It has to do the same as a click on the link.
    return [readAddress(new URL(found.link)), found.name, found.what];
  };
  const alice = { view: 'send', key: 'XPK_ABCD', name: 'Alice & Bob' };
  const somebody = { ...alice, name: '' };
  for (const text of ['XPK_ABCD', ' XPK_ABCD\n', 'XPK_AB\r\nCD', 'XPK_AB\n  CD']) assert.deepEqual(find(text), [somebody, '', 'This is somebody’s public key.'], text);
  for (const site of ['https://xipher.org/', app, 'http://localhost:4382/', 'xipher.org/']) {
    assert.deepEqual(find(`${site}#XPK_ABCD`), [somebody, '', 'This is somebody’s link.'], site);
    for (const link of ['?xn=Alice%20%26%20Bob#XPK_AB\nCD', '?xk=XPK_ABCD&xn=Alice+%26+Bob\n']) assert.deepEqual(find(site + link), [alice, 'Alice & Bob', 'This is the link of Alice & Bob.'], site + link);
  }
  const website = { view: 'resolve', address: 'https://alice.com/work' };
  for (const site of ['https://xipher.org/', app]) assert.deepEqual(find(`${site}?xk=alice.com/work`), [website, '', 'This is somebody’s link. Their public key is at alice.com.'], site);

  // Everything else is a message.
  const messages = ['', 'XPK_', 'XPK_ABCD is my key', 'My key: XPK_ABCD', 'XPK_abcd', 'https://xipher.org/#XPK_ABCD Hello', 'https://xipher.org/#XPK_ABCD\nHello'];
  const others = ['https://xipher.org/', 'alice.com', 'https://alice.com', 'https://alice.com/?xk=bob.com', 'https://xipher.org/docs/?xk=alice.com', 'https://xipher.org/?xk=XSK_ABCD', 'https://xipher.org/?xk=http://alice.com', 'https://xipher.org/#XCT_ABCD', 'ftp://alice.com/#XPK_ABCD', 'javascript:alert(1)#XPK_ABCD'];
  for (const text of [...messages, ...others]) assert.equal(find(text), undefined, text);
});

test('public keys of websites are looked for where the command line does it', () => {
  const known = 'https://alice.com/.well-known/xipher';
  for (const address of ['alice.com', 'https://alice.com', ' https://alice.com/ ']) assert.deepEqual(places(address), [known], address);
  assert.deepEqual(places('alice.com/work'), ['https://alice.com/work', 'https://alice.com/work/.well-known/xipher']);
  assert.deepEqual(places('https://alice.com/work/'), ['https://alice.com/work/', 'https://alice.com/work/.well-known/xipher']);
  assert.deepEqual(places('localhost:8080'), ['http://localhost:8080/.well-known/xipher']);
  // Nobody may use a link to look around in the network of somebody else.
  const forbidden = ['', 'http://alice.com', 'ftp://alice.com', '10.0.0.1', '172.16.3.4', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '127.0.0.2', '0x0a000001', '[fe80::1]', '[fd00::1]', '[::ffff:10.0.0.1]', 'router.local', 'nas.lan', 'git.internal', 'printer.home.arpa', 'app.localhost'];
  for (const address of forbidden) assert.deepEqual(places(address.includes('://') || !address ? address : `https://${address}`), [], address);
});

test('public keys of websites are read in both forms', () => {
  assert.deepEqual(readPublished('{"publicKey": " XPK_ABC ", "name": "Alice\\u202e"}'), { key: 'XPK_ABC', name: 'Alice' });
  assert.deepEqual(readPublished('{"publicKey": "XPK_ABC", "name": 7}'), { key: 'XPK_ABC', name: '' });
  assert.deepEqual(readPublished('XPK_ABC\n'), { key: 'XPK_ABC', name: '' });
  for (const body of ['', '<!doctype html>', '{"publicKey": "XSK_ABC"}', '{"name": "Alice"}', 'null']) assert.equal(readPublished(body), undefined, body);
});
