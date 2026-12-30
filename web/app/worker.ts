/**
 * Everything that calculates runs here, next to the page and not inside of it. Making a key from a password takes about
 * a second, and the page would stand still for that long.
 */
import { FUNCTIONS } from './functions.ts';

interface Call {
  id: number;
  name: string;
  values: unknown[];
}
type Run = (...values: unknown[]) => unknown;

declare const importScripts: (address: string) => void;
const scope = globalThis as unknown as Record<string, Run> & { window: unknown; XIPHER_WASM_PATH: string };
const root = new URL('../../', location.href);

// The module puts its functions there. It was made for pages.
scope.window = scope;
scope.XIPHER_WASM_PATH = new URL(WASM_MODULE, root).href;
importScripts(new URL(WASM_LOADER, root).href);
const functions = (scope.initXipherWasm!() as Promise<unknown>).then(() => new Map<string, Run>(FUNCTIONS.map((name) => [name, scope[name]!])));

const answer = postMessage as (message: object, transfer?: Transferable[]) => void;
functions.then(
  () => answer({ isReady: true }),
  (error: unknown) => answer({ problem: String(error) }),
);

addEventListener('message', async ({ data }: MessageEvent<Call>) => {
  const { id, name, values } = data;
  try {
    const run = (await functions).get(name);
    if (!run) throw new Error(`There is no function ${name}`);
    const result = (await run(...values)) as { result?: unknown; error?: string };
    // Parts of files move over without being copied.
    answer({ id, result }, result.result instanceof Uint8Array ? [result.result.buffer as ArrayBuffer] : []);
  } catch (error) {
    answer({ id, problem: String(error) });
  }
});
