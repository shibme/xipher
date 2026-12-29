import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { after, test } from 'node:test';

const script = join(import.meta.dirname, '../static/install/install.sh');
const folder = mkdtempSync(join(tmpdir(), 'xipher-install-'));
after(() => rmSync(folder, { recursive: true, force: true }));

const tool = (name: string, lines: string): void => writeFileSync(join(folder, name), `#!/bin/sh\n${lines}\n`, { mode: 0o755 });
tool('uname', '[ "$1" = -s ] && echo "$SYSTEM" || echo "$MACHINE"');
tool('sysctl', 'echo "${TRANSLATED:-0}"');
// Nothing here reaches the network. The address is always the last word, and the file comes after --output.
tool('curl', `for address; do :; done
echo "$address" >> "$ASKED"
while [ $# -gt 1 ]; do [ "$1" = --output ] && file="$2"; shift; done
case "$address" in
*checksums.txt) echo "0000  xipher_linux_amd64.zip" > "$file" ;;
*) echo "damaged" > "$file" ;;
esac`);

/** Runs the script for another computer, and says which addresses it asks for. */
function install(environment: Record<string, string>, ...words: string[]): { asked: string[]; said: string; target: string } {
  const [asked, target] = [join(folder, 'asked'), join(folder, 'target')];
  rmSync(asked, { force: true });
  const { stdout, stderr, status } = spawnSync('sh', [script, ...words], {
    encoding: 'utf8',
    env: { HOME: folder, PATH: `${folder}${delimiter}${process.env.PATH}`, ASKED: asked, XIPHER_INSTALL: target, ...environment },
  });
  // The checksum never fits here, so it must never come to an end.
  assert.equal(status, 1);
  return { asked: existsSync(asked) ? readFileSync(asked, 'utf8').trim().split('\n') : [], said: stdout + stderr, target };
}

test('every computer gets the program that belongs to it', () => {
  const computers: [system: string, machine: string, archive: string, more?: Record<string, string>][] = [
    ['Linux', 'x86_64', 'xipher_linux_amd64.zip'],
    ['Linux', 'aarch64', 'xipher_linux_arm64.zip'],
    ['Linux', 'armv7l', 'xipher_linux_arm.zip'],
    ['Darwin', 'arm64', 'xipher_darwin_arm64.zip'],
    ['Darwin', 'x86_64', 'xipher_darwin_amd64.zip'],
    ['Darwin', 'x86_64', 'xipher_darwin_arm64.zip', { TRANSLATED: '1' }],
    ['MINGW64_NT-10.0-22631', 'x86_64', 'xipher_windows_amd64.zip'],
    ['MSYS_NT-10.0-26100', 'x86_64', 'xipher_windows_arm64.zip', { PROCESSOR_ARCHITEW6432: 'ARM64' }],
  ];
  const workflow = readFileSync(join(import.meta.dirname, '../../.github/workflows/release.yaml'), 'utf8');
  for (const [system, machine, archive, more] of computers) {
    const { asked } = install({ SYSTEM: system, MACHINE: machine, ...more });
    assert.equal(asked[0], `https://github.com/shibme/xipher/releases/latest/download/${archive}`);
    const [, os, arch] = archive.match(/_(\w+)_(\w+)\./)!;
    assert.match(workflow, new RegExp(`asset_os: ${os}, asset_arch: ${arch},`), archive);
  }
  for (const [system, machine] of [['Linux', 'armv6l'], ['Linux', 'riscv64'], ['FreeBSD', 'amd64']] as const) {
    const { asked, said } = install({ SYSTEM: system, MACHINE: machine });
    assert.deepEqual(asked, []);
    assert.match(said, /there is no program for/);
  }
});

test('a version can be given with or without its first letter', () => {
  for (const version of ['v1.2.3', '1.2.3']) assert.equal(install({ SYSTEM: 'Linux', MACHINE: 'x86_64' }, version).asked[0], 'https://github.com/shibme/xipher/releases/download/v1.2.3/xipher_linux_amd64.zip');
});

test('nobody gets a program that arrives damaged', () => {
  const { said, target } = install({ SYSTEM: 'Linux', MACHINE: 'x86_64' });
  assert.match(said, /the download is damaged/);
  assert.ok(!existsSync(target));
});

test('the script for Windows asks for programs that exist', () => {
  const windows = readFileSync(join(import.meta.dirname, '../static/install/install.ps1'), 'utf8');
  assert.match(windows, /"xipher_windows_\$Arch\.zip"/);
  assert.match(windows, /'AMD64' \{ 'amd64' \}\s+'ARM64' \{ 'arm64' \}/);
  assert.match(windows, /Get-FileHash \$Zip -Algorithm SHA256/);
});
