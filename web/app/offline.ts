import { root } from './place.ts';

/** Keeps a copy of the app in the browser, so that it also opens without a network. */
export function workOffline(): void {
  if (!('serviceWorker' in navigator)) return;
  const start = async (): Promise<void> => {
    // Older versions had one that only looked after the scripts, and kept the module in a database.
    for (const registration of await navigator.serviceWorker.getRegistrations()) if (registration.scope === new URL('js/', root).href) await registration.unregister();
    indexedDB.deleteDatabase('xipher-wasm');
    await navigator.serviceWorker.register(new URL('service-worker.js', root));
  };
  const run = (): void => void start().catch((error: unknown) => console.warn('Xipher only works online here:', error));
  if (document.readyState === 'complete') run();
  else addEventListener('load', run);
}
