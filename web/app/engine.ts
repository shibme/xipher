import { root } from './place.ts';

/** The functions of the WebAssembly module. On this page, each one asks the worker, and returns the same as the original. */
const NAMES = [
  'xipherNewSecretKey',
  'xipherSecretKeyFromSeed',
  'xipherGetPublicKey',
  'xipherEncryptStr',
  'xipherDecryptStr',
  'xipherNewEncryptingTransformer',
  'xipherEncryptThroughTransformer',
  'xipherCloseEncryptingTransformer',
  'xipherNewDecryptingTransformer',
  'xipherDecryptThroughTransformer',
  'xipherCloseDecryptingTransformer',
] as const;

interface Answer {
  id?: number;
  result?: unknown;
  problem?: string;
  isReady?: boolean;
}

const waiting = new Map<number, { resolve: (value: unknown) => void; reject: (error: Error) => void }>();
let count = 0;

const worker = new Worker(new URL(WORKER, root));
/** Done as soon as Xipher can calculate. It fails if the browser can't load or run it. */
export const ready = new Promise<void>((resolve, reject) => {
  const fail = (reason: string): void => {
    const error = new Error(`Xipher could not start: ${reason}`);
    reject(error);
    for (const call of waiting.values()) call.reject(error);
    waiting.clear();
  };
  worker.addEventListener('error', ({ message }) => fail(message || 'its code could not be loaded'));
  worker.addEventListener('message', ({ data: { id, result, problem, isReady } }: MessageEvent<Answer>) => {
    if (isReady) resolve();
    else if (id === undefined) fail(problem ?? 'nobody knows why');
    else {
      const call = waiting.get(id);
      waiting.delete(id);
      if (problem) call?.reject(new Error(problem));
      else call?.resolve(result);
    }
  });
});
ready.catch((error: unknown) => console.error(error));

for (const name of NAMES) {
  Object.assign(globalThis, {
    [name]: (...values: unknown[]) =>
      new Promise((resolve, reject) => {
        const id = ++count;
        waiting.set(id, { resolve, reject });
        worker.postMessage({ id, name, values });
      }),
  });
}
// What `xipher.js` waits for
Object.assign(globalThis, { initXipherWasm: () => ready });
