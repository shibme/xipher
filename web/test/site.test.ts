import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { buildSite } from './built.ts';

const { folder, remove } = buildSite();
after(remove);
const read = (name: string): string => readFileSync(join(folder, name), 'utf8');
const files = readdirSync(folder, { recursive: true, encoding: 'utf8' }).filter((name) => statSync(join(folder, name)).isFile());
const pages = files.filter((name) => name.endsWith('.html') && !name.startsWith('lib/'));

/** Others link to these, some of them in programs that can't change any more. None of them may ever go away. */
const ADDRESSES = [
  ['index.html', 'docs/index.html', 'resolve/index.html', 'web-auth/index.html', 'xkms/index.html', 'xipher/index.html', '404.html'],
  ['docs.md', 'index.md', 'llms.txt', 'docs/llms.txt', 'AGENTS.md', 'skills/xipher/SKILL.md', 'robots.txt', 'sitemap.xml', 'manifest.json', '_headers', '_redirects'],
  ['install/install.sh', 'install/install.ps1', 'lib/StreamSaver/StreamSaver.js', 'lib/StreamSaver/mitm.html', 'lib/StreamSaver/sw.js', 'lib/StreamSaver/LICENSE'],
  ['.well-known/xipher', '.well-known/api-catalog', '.well-known/security.txt', '.well-known/agent-skills/index.json'],
  ['assets/icons/logo-192x192.png', 'assets/icons/logo-512x512.png', 'assets/images/github.svg', 'assets/images/logo.svg'],
  ['assets/previews/demo.gif', 'assets/previews/screenshot-1280x720.png', 'assets/previews/screenshot-720x1280.png'],
].flat();
const ANCHORS = `introduction concepts quickstart cli-install cli-keygen cli-encrypt cli-decrypt cli-webauth cli-env keyref-overview
  keyref-format keyref-hosting web-overview web-receive web-send web-keys web-passkeys stay-unlocked post-quantum web-files
  provider-overview provider-flow provider-open provider-request provider-seal provider-callback provider-security xkms-overview
  xkms-config xkms-seed xkms-auth xkms-api-docs xkms-credentials xkms-pubkeys xkms-browser xkms-helm lib-install lib-usage
  lib-streams lib-rust wasm action selfhost security faq agents arch-overview arch-primitives arch-format arch-analysis
  acknowledgments`.split(/\s+/);

test('nobody’s link breaks', () => {
  for (const name of ADDRESSES) assert.ok(files.includes(name), name);
  const [page, markdown] = [read('docs/index.html'), read('docs.md')];
  assert.equal(ANCHORS.length, 51);
  for (const id of ANCHORS) {
    assert.match(page, new RegExp(` id="${id}"`), id);
    assert.match(markdown, new RegExp(`^<a id="${id}"></a>$`, 'm'), id);
  }
});

test('everything says which release it belongs to', () => {
  for (const name of ['index.html', 'docs/index.html', 'xkms/index.html', 'service-worker.js']) assert.match(read(name), /\b98\.7\.65\b/, name);
  assert.match(read('docs.md'), /98\.7\.65/);
  // The examples must not turn addresses like 0.0.0.0 into a version.
  assert.doesNotMatch(read('docs.md'), /(?<![\d.])0\.0\.0(?![\d.])|98\.7\.65\.\d/);
});

/**
 * One page asks other websites for their public key, and one answers the command line. Everything else only knows its
 * own address. Policies can't name [::1], browsers don't accept that.
 */
const CONNECTIONS: Record<string, string> = {
  'resolve/index.html': "'self' https: http://localhost:* http://127.0.0.1:*",
  'web-auth/index.html': "'self' http://127.0.0.1:* http://localhost:*",
};

test('pages load nothing from elsewhere, and run nothing that is written into them', () => {
  for (const name of pages) {
    const page = read(name);
    const [, policy = ''] = page.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/) ?? [];
    assert.match(policy, /^default-src 'none';/, name);
    const [, connections] = policy.match(/connect-src ([^;]+)/) ?? [];
    assert.equal(connections, name === 'xipher/index.html' ? undefined : (CONNECTIONS[name] ?? "'self'"), name);
    assert.doesNotMatch(policy.replace(/connect-src [^;]+/, ''), /unsafe|\*|data:|blob:|https?:/, name);
    for (const [tag] of page.matchAll(/<(?:script|img|iframe|link(?=[^>]*rel="(?:stylesheet|preload|icon|manifest|apple-touch-icon)"))[^>]*>/gi)) assert.doesNotMatch(tag, /\s(?:src|href)="(?:https?:)?\/\//, name);
    assert.doesNotMatch(page, /\son[a-z]+="|javascript:/, name);
  }
  for (const name of files.filter((file) => file.endsWith('.css'))) assert.doesNotMatch(read(name), /url\(["']?(?:https?:)?\/\/|@import/, name);
});

test('the code for credential providers finds its dialog', () => {
  const page = read('index.html');
  const code = readFileSync(join(import.meta.dirname, '../app/provider.js'), 'utf8');
  const ids = [...code.matchAll(/getElementById\("([^"]+)"\)/g)].map(([, id]) => id!);
  assert.ok(ids.length > 15);
  for (const id of ids) assert.match(page, new RegExp(` id="${id}"`), id);
  assert.match(page, /<!--[^>]*xipher-same-origin-provider|<!--[\s\S]*?<meta name="xipher-same-origin-provider" content="\/login">[\s\S]*?-->/, 'people who host this themselves look for it');
});

test('the go command finds the package', () => {
  assert.match(read('xipher/index.html'), /<meta name="go-import" content="xipher\.org\/xipher git https:\/\/github\.com\/shibme\/xipher">/);
});

test('what the app keeps for times without a network is all there', () => {
  const kept = [...read('service-worker.js').matchAll(/\["[^\]]*"\]/g)].flatMap(([list]) => JSON.parse(list) as string[]);
  assert.ok(kept.length > 20);
  for (const path of kept) {
    const [name = ''] = path.split('?');
    assert.ok(files.includes(!name || name.endsWith('/') ? `${name}index.html` : name), path);
  }
  for (const [, name] of read('index.html').matchAll(/(?:src|href)="\.\/(assets\/hashed\/[^"]+)"/g)) assert.ok(kept.includes(name!), name);
});

test('the documentation names the GitHub Action of this release', () => {
  // A release only moves the tag of its own major version. The older ones stay behind.
  const [, major] = readFileSync(join(import.meta.dirname, '../../rust/Cargo.toml'), 'utf8').match(/^version = "(\d+)\./m)!;
  for (const name of ['docs.md', 'llms.txt']) {
    const versions = [...read(name).matchAll(/shibme\/xipher@v?([\w.]+)/g)].map(([, version]) => version);
    assert.ok(versions.length > 0 && versions.every((version) => version === major), `${name}: ${versions.join()} instead of ${major}`);
  }
});

test('the documentation knows every setting of XKMS', () => {
  const example = readFileSync(join(import.meta.dirname, '../../rust/crates/xipher-kms/assets/xkms.example.yaml'), 'utf8');
  const documentation = read('docs.md');
  const settings = new Set([...example.matchAll(/^\s*(?:# )?([a-z_]+):(?= |$)/gm)].map(([, name]) => name!));
  for (const name of ['server', 'seed_file', 'providers', 'use_pkce', 'redirect_delay', 'post_quantum', 'allowed']) assert.ok(settings.has(name), name);
  // These are names of providers in the example, not settings.
  for (const name of ['github']) settings.delete(name);
  for (const name of settings) assert.match(documentation, new RegExp(`\\b${name}\\b`), name);
});
