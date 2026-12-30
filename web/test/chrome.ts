/** A small remote control for Chrome, so that the tests need no package for it. */
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const PLACES = ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'];
export const chrome = [process.env.CHROME_PATH, ...PLACES].find((path) => path && existsSync(path));

interface Message {
  id?: number;
  method?: string;
  sessionId?: string;
  params?: { exceptionDetails?: { text: string; exception?: { description?: string } }; entry?: { level: string; text: string }; type?: string; args?: { value?: unknown; description?: string }[] };
  result?: object;
  error?: { message: string };
}

export interface Tab {
  /** What went wrong on the page: errors in its code, and everything that its policy has stopped. */
  problems: string[];
  open(address: string): Promise<void>;
  /** The value of an expression on the page. */
  read<T>(expression: string): Promise<T>;
  /** Waits until an expression on the page is true. */
  until<T>(expression: string): Promise<T>;
  /** Clicks on something as soon as it is at rest and nothing is in front of it. If it is outside of the window, the page scrolls to it. */
  click(selector: string): Promise<void>;
  type(text: string): Promise<void>;
  /** From now on, the tab is on a phone with this width. */
  shrink(width: number): Promise<void>;
}

export interface Browser {
  /** A tab that shares nothing with the others, like the browser of another person. Downloads go to this folder. */
  stranger(downloads?: string): Promise<Tab>;
  close(): Promise<void>;
}

export async function launch(): Promise<Browser> {
  const profile = mkdtempSync(join(tmpdir(), 'xipher-chrome-'));
  // The sandbox doesn't work on every build server. This only opens our own pages.
  const options = ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', '--mute-audio', ...(process.env.CI ? ['--no-sandbox'] : [])];
  const program = spawn(chrome!, [...options, 'about:blank'], { stdio: 'ignore' });
  const gone = new Promise((resolve) => program.once('exit', resolve));
  const door = join(profile, 'DevToolsActivePort');
  for (let tries = 0; !existsSync(door) || !readFileSync(door, 'utf8').includes('\n'); tries++) {
    if (tries > 300 || program.exitCode !== null) throw new Error('Chrome did not start');
    await sleep(100);
  }
  const [port, path] = readFileSync(door, 'utf8').split('\n');
  const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = () => reject(new Error('Chrome does not answer'));
  });

  let count = 0;
  const waiting = new Map<number, (message: Message) => void>();
  const listeners = new Set<(message: Message) => void>();
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(String(data)) as Message;
    if (message.id) waiting.get(message.id)?.(message);
    else for (const listener of listeners) listener(message);
  };
  const send = async <T>(method: string, params: object = {}, sessionId?: string): Promise<T> => {
    const id = ++count;
    const { promise: answer, resolve, reject } = Promise.withResolvers<Message>();
    waiting.set(id, resolve);
    // Chrome can hang. Then the test has to fail, and not to wait forever.
    const limit = setTimeout(() => reject(new Error(`Chrome doesn't answer to ${method}`)), 60_000);
    socket.send(JSON.stringify({ id, method, params, sessionId }));
    const { result, error } = await answer.finally(() => {
      clearTimeout(limit);
      waiting.delete(id);
    });
    if (error) throw new Error(`${method}: ${error.message}`);
    return result as T;
  };

  async function stranger(downloads?: string): Promise<Tab> {
    const { browserContextId } = await send<{ browserContextId: string }>('Target.createBrowserContext');
    if (downloads) await send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads, browserContextId });
    const { targetId } = await send<{ targetId: string }>('Target.createTarget', { url: 'about:blank', browserContextId, width: 1280, height: 860 });
    const { sessionId } = await send<{ sessionId: string }>('Target.attachToTarget', { targetId, flatten: true });
    const call = <T>(method: string, params?: object): Promise<T> => send(method, params, sessionId);
    const problems: string[] = [];
    listeners.add(({ sessionId: from, method, params }) => {
      if (from !== sessionId) return;
      if (method === 'Runtime.exceptionThrown') problems.push(params?.exceptionDetails?.exception?.description ?? params?.exceptionDetails?.text ?? 'An error');
      if (method === 'Runtime.consoleAPICalled' && params?.type === 'error') problems.push((params.args ?? []).map(({ value, description }) => description ?? String(value)).join(' '));
      if (method === 'Log.entryAdded' && params?.entry?.level === 'error') problems.push(params.entry.text);
    });
    for (const domain of ['Page', 'Runtime', 'Log']) await call(`${domain}.enable`);
    // Otherwise only one of the tabs may move, and nobody could click in the others.
    await call('Emulation.setFocusEmulationEnabled', { enabled: true });

    async function read<T>(expression: string): Promise<T> {
      const { result, exceptionDetails } = await call<{ result: { value: T }; exceptionDetails?: { exception?: { description?: string } } }>('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true });
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description);
      return result.value;
    }
    async function until<T>(expression: string): Promise<T> {
      const end = Date.now() + 30_000;
      let last: unknown;
      while (Date.now() < end) {
        try {
          last = await read<T>(expression);
          if (last) return last as T;
        } catch (error) {
          // While one page follows another, there is nothing to ask.
          last = error;
        }
        await sleep(50);
      }
      throw new Error(`Still not: ${expression}. The last answer was ${String(last)}. ${problems.join('\n')}`);
    }
    return {
      problems,
      read,
      until,
      async open(address) {
        await call('Page.navigate', { url: address });
        await until(`location.href === ${JSON.stringify(address)} && document.readyState === 'complete'`);
      },
      async click(selector) {
        const [x, y] = await until<[number, number]>(`(async () => {
          const element = document.querySelector(${JSON.stringify(selector)});
          const find = () => {
            const { x, y, width, height } = element.getBoundingClientRect();
            return [x + width / 2, y + height / 2];
          };
          const before = find();
          for (let frame = 0; frame < 3; frame++) await new Promise(requestAnimationFrame);
          const middle = find();
          // On a slow computer, an animation can take a while to start. Until then, everything seems to be at rest.
          const isMoving = document.getAnimations().some(({ playState, effect }) => playState === 'running' && effect.getComputedTiming().endTime < Infinity && effect.target.contains(element));
          if (isMoving || String(before) !== String(middle)) return false;
          const front = document.elementFromPoint(...middle);
          if (!front) element.scrollIntoView({ block: 'center', behavior: 'instant' });
          return !element.disabled && element.contains(front) && middle;
        })()`);
        for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await call('Input.dispatchMouseEvent', { type, x, y, button: type === 'mouseMoved' ? 'none' : 'left', clickCount: 1 });
      },
      type: (text) => call('Input.insertText', { text }),
      shrink: (width) => call('Emulation.setDeviceMetricsOverride', { width, height: 640, deviceScaleFactor: 1, mobile: true }),
    };
  }

  async function close(): Promise<void> {
    const limit = setTimeout(() => program.kill('SIGKILL'), 10_000);
    socket.send(JSON.stringify({ id: ++count, method: 'Browser.close' }));
    await gone;
    clearTimeout(limit);
    rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
  return { stranger, close };
}
