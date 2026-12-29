/*
 * Gets a public key from another website and goes back to the app with it. The app itself may not connect to anything
 * but its own address.
 */
import '../src/client/site.ts';
import { one } from '../src/client/dom.ts';
import { places, readPublished } from './lookup.ts';
import { root } from './place.ts';

const LARGEST = 8 * 1024;
const PATIENCE = 10_000;

/** The app has a message for each of these. */
type Reason = 'invalid' | 'network' | 'status' | 'toolarge' | 'badkey' | 'timeout';
class Problem extends Error {
  readonly reason: Reason;
  constructor(reason: Reason) {
    super(reason);
    this.reason = reason;
  }
}

async function get(place: string): Promise<{ key: string; name: string }> {
  const signal = AbortSignal.timeout(PATIENCE);
  const late = (error: unknown): never => {
    // Browsers don't say whether the server is not there or doesn't let other websites read its answers.
    throw new Problem(error instanceof DOMException && ['AbortError', 'TimeoutError'].includes(error.name) ? 'timeout' : 'network');
  };
  const response = await fetch(place, { signal, headers: { accept: 'application/json, text/plain' }, credentials: 'omit', referrerPolicy: 'no-referrer' }).catch(late);
  if (!response.ok) throw new Problem('status');
  const body = await response.arrayBuffer().catch(late);
  if (body.byteLength > LARGEST) throw new Problem('toolarge');
  const found = readPublished(new TextDecoder().decode(body));
  if (!found) throw new Problem('badkey');
  return found;
}

/** Goes back to the app, and only there. Nothing from the address of this page decides about that. */
function back(parameters: Record<string, string>): void {
  location.replace(new URL(`?${new URLSearchParams(parameters)}`, root));
}

async function start(): Promise<void> {
  const known = places(new URLSearchParams(location.search).get('xu') ?? '');
  let reason: Reason = 'invalid';
  if (known[0]) one('[data-status]').textContent = `From ${new URL(known[0]).host}`;
  for (const place of known) {
    try {
      const { key, name } = await get(place);
      return back({ xk: key, ...(name && { xn: name }) });
    } catch (error) {
      reason = error instanceof Problem ? error.reason : 'network';
    }
  }
  back({ xe: reason });
}

void start();
