/** Keeps a copy of the site for times without a network. The build says what belongs to it. */
export {};

interface ExtendableEvent extends Event {
  waitUntil(work: Promise<unknown>): void;
}
interface FetchEvent extends ExtendableEvent {
  request: Request;
  respondWith(response: Promise<Response>): void;
}
interface Worker {
  registration: { scope: string };
  skipWaiting(): Promise<void>;
  clients: { claim(): Promise<void> };
  addEventListener(name: 'install' | 'activate', listener: (event: ExtendableEvent) => void): void;
  addEventListener(name: 'fetch', listener: (event: FetchEvent) => void): void;
}

const worker = globalThis as unknown as Worker;
const CACHE = `xipher-${VERSION}`;
const full = (path: string): string => new URL(path, worker.registration.scope).href;
const lasting = new Set(LASTING.map(full));
/** How long a page may take before the copy has to do. */
const PATIENCE = 4000;

worker.addEventListener('install', (event) => {
  const store = async (): Promise<void> => {
    const cache = await caches.open(CACHE);
    await cache.addAll([...LASTING.map((path) => new Request(full(path))), ...CHANGING.map((path) => new Request(full(path), { cache: 'reload' }))]);
    await worker.skipWaiting();
  };
  event.waitUntil(store());
});

worker.addEventListener('activate', (event) => {
  const clean = async (): Promise<void> => {
    for (const name of await caches.keys()) if (name.startsWith('xipher-') && name !== CACHE) await caches.delete(name);
    await worker.clients.claim();
  };
  event.waitUntil(clean());
});

/** The names of these files change with what is in them, so a copy is always right. */
async function fromCopy(request: Request): Promise<Response> {
  return (await caches.match(request)) ?? fetch(request);
}

/** Everything else comes from the network if there is one, so that nobody is stuck with an old version. */
async function fromNetwork(request: Request): Promise<Response> {
  const copy = (): Promise<Response | undefined> => caches.match(request, { ignoreSearch: request.mode === 'navigate' });
  const answer = fetch(request);
  const patience = new Promise<undefined>((resolve) => setTimeout(resolve, PATIENCE));
  try {
    return (await Promise.race([answer, patience])) ?? (await copy()) ?? (await answer);
  } catch (error) {
    const known = await copy();
    if (known) return known;
    throw error;
  }
}

worker.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET' || !request.url.startsWith(worker.registration.scope)) return;
  event.respondWith(lasting.has(request.url) ? fromCopy(request) : fromNetwork(request));
});
