/**
 * Builds the website and the web app into `build`, or into the folder that is given as an argument.
 *
 *     npm run build
 *
 * XIPHER_VERSION names the release. Otherwise it is the version in rust/Cargo.toml.
 * XIPHER_WITHOUT_WASM=1 builds the pages without the WebAssembly module, for a look at them or for the checks.
 */
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, parse, relative, resolve } from 'node:path';
import { build as bundle, transform, type BuildOptions } from 'esbuild';
import { checkSite } from './src/check.ts';
import { layout, type Assets, type Page, type ScriptName } from './src/layout.ts';
import { cleanMarkdown, parseDocument } from './src/markdown.ts';
import { authPage } from './src/pages/auth.ts';
import { docsPage, searchIndex } from './src/pages/docs.ts';
import { goPage } from './src/pages/go.ts';
import { homePage } from './src/pages/home.ts';
import { missingPage } from './src/pages/missing.ts';
import { resolvePage } from './src/pages/resolve.ts';
import { xkmsPage } from './src/pages/xkms.ts';
import { changedOn, site } from './src/site.ts';
import { docsWidgets } from './src/widgets.ts';

const root = import.meta.dirname;
const target = resolve(process.argv[2] ?? join(root, 'build'));
/** Everything goes here first, so that there is always a complete site at the target. */
const out = `${target}-${process.pid}`;
process.on('exit', () => rmSync(out, { recursive: true, force: true }));

const read = (name: string): string => readFileSync(join(root, name), 'utf8');

function write(name: string, content: string | Uint8Array): string {
  mkdirSync(dirname(join(out, name)), { recursive: true });
  writeFileSync(join(out, name), content);
  return name;
}

const hash = (content: string | Uint8Array): string => createHash('sha256').update(content).digest('hex').slice(0, 10);

/** The name changes with the content, so browsers can keep the file for as long as they like. */
function writeAsset(name: string, content: string | Uint8Array): string {
  const { name: stem, ext } = parse(name);
  return write(`assets/hashed/${stem}-${hash(content)}${ext}`, content);
}

/** Everything that runs in current browsers from the last two and a half years. */
const SCRIPTS: BuildOptions = { bundle: true, minify: true, target: 'es2022', legalComments: 'none', absWorkingDir: root };

async function bundleOne(entry: string, define: Record<string, string> = {}): Promise<string> {
  const { outputFiles } = await bundle({ ...SCRIPTS, entryPoints: [entry], format: 'iife', write: false, define });
  return outputFiles[0]!.text;
}

/** Scripts from before there were modules. They share their names with everything on the page, so these have to stay as they are. */
const joinClassic = async (...names: string[]): Promise<string> => (await transform(names.map((name) => read(`app/${name}`)).join('\n'), { minify: true, target: 'es2022', legalComments: 'none' })).code;

async function bundleStyles(font: string): Promise<string> {
  const { outputFiles } = await bundle({ entryPoints: [join(root, 'src/styles/main.css')], bundle: true, minify: true, write: false, target: ['chrome123', 'safari17.5', 'firefox128'], external: ['../images/*'] });
  const face = `@font-face{font-family:Mona;src:url(${basename(font)}) format("woff2");font-weight:200 900;font-stretch:75% 125%;font-display:swap}`;
  return writeAsset('site.css', face + outputFiles[0]!.text);
}

/** The WebAssembly module keeps its address, because others may use it, too. What changes is what follows the question mark. */
function addWasm(): Record<string, string> {
  if (process.env.XIPHER_WITHOUT_WASM) return { WASM_LOADER: '""', WASM_MODULE: '""' };
  const files = ['xipher.js', 'xipher.wasm'].map((name) => {
    const from = join(root, 'wasm', name);
    if (!existsSync(from)) throw new Error(`web/wasm/${name} is missing. Build it with: sh rust/scripts/build-wasm.sh web/wasm`);
    const content = readFileSync(from);
    write(`wasm/${name}`, content);
    return `wasm/${name}?v=${hash(content)}`;
  });
  return { WASM_LOADER: JSON.stringify(files[0]), WASM_MODULE: JSON.stringify(files[1]) };
}

async function bundleModules(define: Record<string, string>): Promise<Record<'site' | 'home' | 'auth' | 'resolve', string>> {
  const entries = { site: 'src/client/site.ts', home: 'app/home.ts', auth: 'app/auth.ts', resolve: 'app/resolve.ts' };
  const { metafile } = await bundle({
    ...SCRIPTS,
    entryPoints: entries,
    format: 'esm',
    splitting: true,
    outdir: join(out, 'assets/hashed'),
    entryNames: '[name]-[hash]',
    chunkNames: 'part-[hash]',
    metafile: true,
    define,
  });
  const found = Object.entries(metafile.outputs).flatMap(([file, { entryPoint }]) => (entryPoint ? [[entryPoint, `assets/hashed/${basename(file)}`]] : []));
  const byEntry = Object.fromEntries(found) as Record<string, string>;
  return Object.fromEntries(Object.entries(entries).map(([name, entry]) => [name, byEntry[entry]!])) as Record<keyof typeof entries, string>;
}

/** All files of a folder in the new site. */
const filesIn = (folder: string): string[] =>
  readdirSync(join(out, folder), { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => relative(out, join(entry.parentPath, entry.name)))
    .sort();

cpSync(join(root, 'static'), out, { recursive: true });

const markdown = read('content/docs.md').replace(/(?<![\d.])0\.0\.0(?![\d.])/g, site.version);
const document = parseDocument(markdown, docsWidgets);
const typeface = join(root, 'node_modules/@fontsource-variable/mona-sans');
const font = writeAsset('mona-sans.woff2', readFileSync(join(typeface, 'files/mona-sans-latin-standard-normal.woff2')));
write('assets/fonts/mona-sans-license.txt', readFileSync(join(typeface, 'LICENSE')));

const wasm = addWasm();
const worker = writeAsset('worker.js', await bundleOne('app/worker.ts', wasm));
const search = writeAsset('search.json', JSON.stringify(searchIndex(document)));
const scripts: Record<ScriptName, string> = {
  core: writeAsset('core.js', await joinClassic('xipher.js', 'datastore.js', 'passkey.js')),
  provider: writeAsset('provider.js', await joinClassic('provider.js')),
  ...(await bundleModules({ WORKER: JSON.stringify(worker) })),
};
const assets: Assets = { font, styles: await bundleStyles(font), early: writeAsset('early.js', await bundleOne('app/early.ts')), scripts, search };

write('docs.md', cleanMarkdown(markdown));
const pages: Page[] = [homePage(document), docsPage(document), xkmsPage(document), authPage(), resolvePage(), missingPage()];
const markup = new Map(pages.map((page): [string, string] => [page.path, layout(page, assets)]));
markup.set('xipher/', goPage(assets.styles));
for (const [path, text] of markup) write(path === '' || path.endsWith('/') ? `${path}index.html` : path, text);

const SOURCES: Partial<Record<Page['name'], string>> = { home: 'pages/home.ts', docs: '../content/docs.md', xkms: 'pages/xkms.ts' };
write(
  'sitemap.xml',
  `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${pages
  .filter(({ isPublic }) => isPublic)
  .map(({ path, name }) => `  <url><loc>${site.url(path)}</loc><lastmod>${changedOn(SOURCES[name]!)}</lastmod></url>`)
  .join('\n')}
</urlset>
`,
);

/* What the app needs without a network: all of its pages, and every file with a name of its own. */
const lasting = [...filesIn('assets/hashed'), ...Object.values(wasm).flatMap((name) => JSON.parse(name) || [])] as string[];
const changing = ['', 'docs/', 'xkms/', 'web-auth/', 'resolve/', '404.html', 'manifest.json', 'docs.md', 'assets/images/logo.svg', 'assets/icons/logo-192x192.png', ...filesIn('lib')];
write('service-worker.js', await bundleOne('app/service-worker.ts', { VERSION: JSON.stringify(`${site.version}-${hash([...lasting, ...markup.values()].join('\n'))}`), LASTING: JSON.stringify(lasting), CHANGING: JSON.stringify(changing) }));

checkSite(out, markup);
rmSync(target, { recursive: true, force: true });
renameSync(out, target);
console.log(`Built Xipher ${site.version} into ${relative(process.cwd(), target) || '.'}`);
