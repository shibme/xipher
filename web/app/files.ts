import { root } from './place.ts';

interface SaveHandle {
  createWritable(): Promise<Output>;
  getFile(): Promise<File>;
  remove?(): Promise<void>;
}
type SavePicker = (options: { suggestedName: string; types?: { description: string; accept: Record<string, string[]> }[] }) => Promise<SaveHandle>;
interface StreamSaver {
  mitm: string;
  createWriteStream(name: string): Output;
}
type Output = WritableStream<Uint8Array<ArrayBuffer>>;

/** Where the result of a file goes. */
export interface Target {
  name: string;
  /** The browser puts it into its downloads. Otherwise, somebody has chosen a place. */
  isDownload: boolean;
  output: Output;
  /** If something goes wrong: was it the place? There may be no room, or somebody has stopped the download. */
  isBroken(): boolean;
  /** Cleans up after a file that was not finished. */
  drop(): Promise<void>;
}

const UNITS = ['bytes', 'KB', 'MB', 'GB', 'TB'];
export function sizeInWords(size: number): string {
  const step = size ? Math.min(UNITS.length - 1, Math.floor(Math.log(size) / Math.log(1000))) : 0;
  const value = size / 1000 ** step;
  return `${value.toLocaleString('en', { maximumFractionDigits: step && value < 100 ? 1 : 0 })} ${size === 1 ? 'byte' : UNITS[step]}`;
}

async function loadStreamSaver(): Promise<StreamSaver> {
  // Its own worker has to be there first. Otherwise it would take the one that keeps the app working offline.
  if ('serviceWorker' in navigator) await navigator.serviceWorker.register(new URL('lib/StreamSaver/sw.js', root), { scope: new URL('lib/StreamSaver/', root).pathname });
  await new Promise<void>((resolve, reject) => {
    const script = document.createElement('script');
    script.src = new URL('lib/StreamSaver/StreamSaver.js', root).href;
    script.onload = () => resolve();
    script.onerror = () => reject(new Error('StreamSaver could not be loaded'));
    document.head.append(script);
  });
  const { streamSaver } = globalThis as unknown as { streamSaver: StreamSaver };
  streamSaver.mitm = new URL('lib/StreamSaver/mitm.html', root).href;
  return streamSaver;
}
let helper: Promise<StreamSaver> | undefined;
/** StreamSaver gives files to the browser piece by piece. It loads as soon as there is a file, so that a download starts at once. */
export function prepareDownload(): Promise<StreamSaver> {
  helper ??= loadStreamSaver();
  helper.catch(() => (helper = undefined));
  return helper;
}

/** Downloads work without StreamSaver too, for example in a private window. But then the whole file is in memory first. */
function collect(name: string): Output {
  const parts: Uint8Array<ArrayBuffer>[] = [];
  return new WritableStream({
    write: (part) => void parts.push(part),
    close() {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob(parts));
      link.download = name;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
    },
  });
}

/** Remembers whether it was the place that failed. */
function watch(place: Output): Pick<Target, 'output' | 'isBroken'> {
  const writer = place.getWriter();
  let isBroken = false;
  const remember = (error: unknown): never => {
    isBroken = true;
    throw error;
  };
  const output = new WritableStream({
    write: (part) => writer.write(part).catch(remember),
    close: () => writer.close().catch(remember),
    abort: (reason) => writer.abort(reason),
  });
  return { output, isBroken: () => isBroken };
}

async function download(name: string): Promise<Target> {
  const place = await prepareDownload().then(
    (streamSaver) => streamSaver.createWriteStream(name),
    (error: unknown) => {
      console.warn('The file is collected in memory first:', error);
      return collect(name);
    },
  );
  return { name, isDownload: true, ...watch(place), drop: async () => undefined };
}

/** Asks where to save a file. Without an answer, or if the browser can't ask, it becomes a download. */
export async function chooseTarget(name: string, isEncrypted: boolean): Promise<Target> {
  const { showSaveFilePicker } = globalThis as { showSaveFilePicker?: SavePicker };
  if (!showSaveFilePicker) return download(name);
  try {
    const handle = await showSaveFilePicker({ suggestedName: name, ...(isEncrypted && { types: [{ description: 'Encrypted by Xipher', accept: { 'application/octet-stream': ['.xipher'] } }] }) });
    return {
      name: (await handle.getFile()).name,
      isDownload: false,
      ...watch(await handle.createWritable()),
      // The browser has already created the file. As long as it is empty, there is nothing in it that anybody could miss.
      async drop() {
        if (!(await handle.getFile()).size) await handle.remove?.();
      },
    };
  } catch (error) {
    // Somebody has closed the dialog. Everything else is worth a note, for example a click that was too long ago.
    if (!(error instanceof DOMException && error.name === 'AbortError')) console.warn('The dialog for saving did not open:', error);
    return download(name);
  }
}
