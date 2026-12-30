/** Shows the site on this computer. Builds it again and reloads the page when something changes. */
import { spawnSync } from 'node:child_process';
import { existsSync, watch } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { respond } from './src/server.ts';

const root = import.meta.dirname;
/** Not the folder of `npm run build`, so that the two never get in each other's way. */
const folder = join(root, 'build-preview');
const port = Number(process.env.PORT ?? 4382);
const watched = !process.argv.includes('--still');

/** When the site was built. */
let built = 0;
function build(): void {
  if (spawnSync(process.execPath, [join(root, 'build.ts'), folder], { stdio: 'inherit' }).status === 0) built = Date.now();
}
/** The page asks again and again. If it waited on an open connection, a few pages would use up all that a browser allows. */
const reload = (): string => `setInterval(async () => {
  const answer = await fetch('/~built').catch(() => undefined);
  if (answer?.ok && (await answer.text()) !== '${built}') location.reload();
}, 500);`;
/** The page for Go has no scripts at all, and its policy forbids them. */
const withReload = (page: string): string => (page.includes('script-src') ? page.replace('</head>', '<script type="module" src="/~reload.js"></script>\n</head>') : page);

createServer((request, response) => {
  if (request.url === '/~built') response.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'no-store' }).end(String(built));
  else if (request.url === '/~reload.js') response.writeHead(200, { 'content-type': 'text/javascript', 'cache-control': 'no-store' }).end(reload());
  else respond(folder, request, response, watched ? withReload : undefined);
}).listen(port, '127.0.0.1', () => console.log(`http://localhost:${port}/`));

build();
if (watched) {
  let timer: NodeJS.Timeout | undefined;
  const sources = ['app', 'content', 'src', 'static', 'wasm'].map((source) => join(root, source)).filter((source) => existsSync(source));
  for (const source of sources) {
    watch(source, { recursive: true }, () => {
      clearTimeout(timer);
      timer = setTimeout(build, 120);
    });
  }
}
