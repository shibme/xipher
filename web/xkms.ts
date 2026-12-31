/**
 * Gives the pages of XKMS the effects and the typeface of the website.
 *
 *     npm run xkms
 *
 * The files are in git, because XKMS is built without Node. A test fails if they are not up to date.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { build } from 'esbuild';

const root = import.meta.dirname;
const typeface = join(root, 'node_modules/@fontsource-variable/mona-sans');
export const target = join(root, '../rust/crates/xipher-kms/assets');

/** The name and the content of each file */
export async function filesForXkms(): Promise<Map<string, Uint8Array>> {
  const { outputFiles } = await build({ entryPoints: [join(root, 'src/client/effects.ts')], bundle: true, minify: true, format: 'iife', target: 'es2022', legalComments: 'none', write: false });
  return new Map([
    ['effects.js', outputFiles[0]!.contents],
    ['fonts/mona-sans.woff2', readFileSync(join(typeface, 'files/mona-sans-latin-standard-normal.woff2'))],
    ['fonts/LICENSE.txt', readFileSync(join(typeface, 'LICENSE'))],
  ]);
}

if (import.meta.main) {
  for (const [name, content] of await filesForXkms()) {
    mkdirSync(dirname(join(target, name)), { recursive: true });
    writeFileSync(join(target, name), content);
    console.log(`${name}: ${content.length} bytes`);
  }
}
