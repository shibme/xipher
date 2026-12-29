import { existsSync, readFileSync, statSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { extname, join, normalize, sep } from 'node:path';

const TYPES: Record<string, string> = {
  '.css': 'text/css; charset=utf-8',
  '.gif': 'image/gif',
  '.html': 'text/html; charset=utf-8',
  '.jpg': 'image/jpeg',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json',
  '.md': 'text/markdown; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
  '.wasm': 'application/wasm',
  '.woff2': 'font/woff2',
  '.xml': 'application/xml',
};

function find(folder: string, path: string): string | undefined {
  const file = join(folder, normalize(path));
  if (file !== folder && !file.startsWith(folder.endsWith(sep) ? folder : folder + sep)) return undefined;
  return [file, join(file, 'index.html')].find((name) => existsSync(name) && statSync(name).isFile());
}

/** Answers as the real host does it: folders end with a slash, and what doesn't exist gets the page for that. */
export function respond(folder: string, request: IncomingMessage, response: ServerResponse, change = (page: string): string => page): void {
  const { pathname, search } = new URL(request.url ?? '/', 'http://localhost');
  const path = decodeURIComponent(pathname);
  const file = find(folder, path);
  if (file?.endsWith('index.html') && !path.endsWith('/') && !path.endsWith('index.html')) {
    response.writeHead(308, { location: `${pathname}/${search}` }).end();
    return;
  }
  const served = file ?? join(folder, '404.html');
  const type = TYPES[extname(served)] ?? 'application/octet-stream';
  const body = readFileSync(served);
  response.writeHead(file ? 200 : 404, { 'content-type': type, 'cache-control': path.includes('/hashed/') ? 'public, max-age=31536000, immutable' : 'no-cache' });
  response.end(type.startsWith('text/html') ? change(body.toString()) : body);
}
