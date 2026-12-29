import { root } from './place.ts';

interface SaveHandle {
  createWritable(): Promise<WritableStream>;
  getFile(): Promise<File>;
  remove?(): Promise<void>;
}
type SavePicker = (options: { suggestedName: string; types?: { description: string; accept: Record<string, string[]> }[] }) => Promise<SaveHandle>;
interface StreamSaver {
  mitm: string;
  createWriteStream(name: string): WritableStream;
}

/** Where the result of a file goes. */
export interface Target {
  name: string;
  output: WritableStream;
  /** Cleans up after a file that was not finished. */
  drop(): Promise<void>;
}

const UNITS = ['bytes', 'KB', 'MB', 'GB', 'TB'];
export function sizeInWords(size: number): string {
  const step = size ? Math.min(UNITS.length - 1, Math.floor(Math.log(size) / Math.log(1000))) : 0;
  const value = size / 1000 ** step;
  return `${value.toLocaleString('en', { maximumFractionDigits: step && value < 100 ? 1 : 0 })} ${size === 1 ? 'byte' : UNITS[step]}`;
}

/** Browsers without a dialog for this get the file as a download, piece by piece, with some help from StreamSaver. */
async function download(name: string): Promise<Target> {
  const shared = globalThis as { streamSaver?: StreamSaver };
  if (!shared.streamSaver) {
    // Its own worker has to be there first. Otherwise it would take the one that keeps the app working offline.
    if ('serviceWorker' in navigator) await navigator.serviceWorker.register(new URL('lib/StreamSaver/sw.js', root), { scope: new URL('lib/StreamSaver/', root).pathname });
    await new Promise<void>((resolve, reject) => {
      const script = document.createElement('script');
      script.src = new URL('lib/StreamSaver/StreamSaver.js', root).href;
      script.onload = () => resolve();
      script.onerror = () => reject(new Error('The helper for downloads could not be loaded'));
      document.head.append(script);
    });
    shared.streamSaver!.mitm = new URL('lib/StreamSaver/mitm.html', root).href;
  }
  return { name, output: shared.streamSaver!.createWriteStream(name), drop: async () => undefined };
}

/** Asks where to save a file. Returns nothing if somebody changes their mind. */
export async function chooseTarget(name: string, isEncrypted: boolean): Promise<Target | undefined> {
  const { showSaveFilePicker } = globalThis as { showSaveFilePicker?: SavePicker };
  if (!showSaveFilePicker) return download(name);
  try {
    const handle = await showSaveFilePicker({ suggestedName: name, ...(isEncrypted && { types: [{ description: 'Encrypted by Xipher', accept: { 'application/octet-stream': ['.xipher'] } }] }) });
    return {
      name: (await handle.getFile()).name,
      output: await handle.createWritable(),
      // The browser has already created the file. As long as it is empty, there is nothing in it that anybody could miss.
      async drop() {
        if (!(await handle.getFile()).size) await handle.remove?.();
      },
    };
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') return undefined;
    // For example because the click was too long ago, or because the page is inside of a frame.
    console.warn('The dialog for saving did not open:', error);
    return download(name);
  }
}
