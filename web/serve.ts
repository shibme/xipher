/** Shows the site on this computer. Builds it again and reloads the page when something changes. */
import { spawnSync } from 'node:child_process';
import { existsSync, watch } from 'node:fs';
import { createServer, type ServerResponse } from 'node:http';
import { join } from 'node:path';
import { respond } from './src/server.ts';

const root = import.meta.dirname;
/** Not the folder of `npm run build`, so that the two never get in each other's way. */
const folder = join(root, 'build-preview');
const port = Number(process.env.PORT ?? 4382);
const RELOAD = "new EventSource('/~changes').onmessage = () => location.reload();";
const watched = !process.argv.includes('--still');

const build = (): boolean => spawnSync(process.execPath, [join(root, 'build.ts'), folder], { stdio: 'inherit' }).status === 0;
/** The page for Go has no scripts at all, and its policy forbids them. */
const withReload = (page: string): string => (page.includes('script-src') ? page.replace('</head>', '<script type="module" src="/~reload.js"></script>\n</head>') : page);

const open = new Set<ServerResponse>();
createServer((request, response) => {
  if (request.url === '/~changes') {
    response.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' }).write('\n');
    open.add(response);
    request.on('close', () => open.delete(response));
  } else if (request.url === '/~reload.js') response.writeHead(200, { 'content-type': 'text/javascript' }).end(RELOAD);
  else respond(folder, request, response, watched ? withReload : undefined);
}).listen(port, '127.0.0.1', () => console.log(`http://localhost:${port}/`));

build();
if (watched) {
  let timer: NodeJS.Timeout | undefined;
  const sources = ['app', 'content', 'src', 'static', 'wasm'].map((source) => join(root, source)).filter((source) => existsSync(source));
  for (const source of sources) {
    watch(source, { recursive: true }, () => {
      clearTimeout(timer);
      timer = setTimeout(() => build() && open.forEach((response) => response.write('data: changed\n\n')), 120);
    });
  }
}
