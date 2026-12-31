import { confirmOn } from '../src/client/copy.ts';
import { calm, glide, one, replay, wave } from '../src/client/dom.ts';
import { isCiphertext, joinLines, PENDING, readRecipient, type Recipient } from './address.ts';
import { chooseTarget, prepareDownload, sizeInWords, type Target } from './files.ts';
import { chooseKey, ensureKey } from './keys.ts';
import { here } from './place.ts';
import { sheaf } from './sheaf.ts';
import { showToast } from './toast.ts';
import { dropVeil, unveil } from './veil.ts';

/** The same as `URL_MAX_LENGTH` in `keys.rs`. Longer ciphertext is shared as it is. */
const LONGEST_LINK = 65_536;

type Mode = 'encrypt' | 'decrypt';
type Stage = 'input' | 'busy' | 'done';
type Tone = '' | 'good' | 'bad';

const form = one<HTMLFormElement>('[data-work]');
const paper = one('[data-paper]', form);
const text = one<HTMLTextAreaElement>('#text', form);
const veil = one('.veil', form);
const picker = one<HTMLInputElement>('#file', form);
const parcel = one('[data-parcel]', form);
const line = one('.progress-line', form);
const note = one('[data-note]', form);
const action = one<HTMLButtonElement>('[data-action]', form);
const button = (name: string): HTMLButtonElement => one<HTMLButtonElement>(`[data-do=${name}]`, form);
const [pick, reset, share, otherKey] = [button('pick'), button('reset'), button('share-result'), button('other-key')];

/** Whose key encrypts, if somebody has opened the link of another person. */
let receiver: { key: string; name: string } | undefined;
/** Somebody has pasted the link of another person. */
let recipient: Recipient | undefined;
let stage: Stage = 'input';
let mode: Mode = 'encrypt';
let file: File | undefined;
/** The text that came out, if it was a text. */
let result = '';
let transfer: Transfer | undefined;
let drawFile: ((progress: number) => void) | undefined;
/** The key didn't fit. */
let isLocked = false;
/** Somebody is choosing a key, or a place for a file. A second click must not start everything again. */
let isChoosing = false;

const isRunning = (): boolean => Boolean(transfer && !transfer.isEnded());
const LABELS: Record<Stage, Record<Mode, string>> = {
  input: { encrypt: 'Encrypt', decrypt: 'Decrypt' },
  busy: { encrypt: 'Encrypting', decrypt: 'Decrypting' },
  done: { encrypt: 'Copy link', decrypt: 'Copy text' },
};

function say(words: string, tone: Tone = ''): void {
  if (note.textContent === words) return;
  glide(form, () => {
    note.textContent = words;
    note.className = `work-note ${tone}`;
  });
}

/** The field is as high as its text, within limits. */
function fit(): void {
  text.style.height = 'auto';
  text.style.height = `${text.scrollHeight}px`;
}

function paint(): void {
  form.dataset.mode = mode;
  form.dataset.stage = stage;
  text.hidden = Boolean(file);
  text.readOnly = stage !== 'input';
  parcel.hidden = !file;
  paper.dataset.content = isCiphertext(text.value) ? 'cipher' : 'plain';
  action.disabled = stage === 'busy' || (stage === 'input' && !file && !text.value.trim());
  action.hidden = stage === 'done' && !result;
  const label = stage === 'done' && mode === 'encrypt' && !result.startsWith('http') ? 'Copy' : LABELS[stage][mode];
  one('span', action).textContent = recipient ? `Write to ${recipient.name || 'them'}` : label;
  action.classList.toggle('green', mode === 'decrypt');
  action.classList.toggle('busy', stage === 'busy');
  pick.hidden = stage !== 'input' || Boolean(file) || document.documentElement.dataset.view === 'open';
  otherKey.hidden = !isLocked;
  reset.hidden = stage === 'busy' ? !file : stage === 'input' && !file;
  one('span', reset).textContent = stage === 'busy' ? 'Cancel' : 'Start over';
  share.hidden = stage !== 'done' || !result || !navigator.share;
}

/** What somebody sees before anything happens. */
function hint(): void {
  if (stage !== 'input') return;
  if (recipient) say(`${recipient.what} You can use it to write to them.`);
  else if (mode === 'decrypt') say(receiver ? 'This is encrypted already. Your own key opens it, if it was meant for you.' : 'This is encrypted. If it was meant for you, your key opens it.');
  else say(receiver ? '' : 'Only your own key can read it afterwards. To write to somebody else, open their link or paste it here.');
}

function look(): void {
  isLocked = false;
  mode = file ? (file.name.endsWith('.xipher') ? 'decrypt' : 'encrypt') : isCiphertext(text.value) ? 'decrypt' : 'encrypt';
  // Whoever is already writing to somebody can also send them a link.
  recipient = file || receiver ? undefined : readRecipient(text.value, here());
  paint();
  hint();
}

/** Empties the panel. The receiver stays. */
export function startOver(): void {
  [stage, file, result, transfer, drawFile] = ['input', undefined, '', undefined, undefined];
  dropVeil(text, veil);
  text.value = '';
  picker.value = '';
  line.hidden = true;
  look();
  fit();
  document.dispatchEvent(new Event('xipher-over'));
  if (!matchMedia('(pointer: coarse)').matches) text.focus({ preventScroll: true });
}

function take(next: File): void {
  dropVeil(text, veil);
  [stage, file, result, text.value] = ['input', next, '', ''];
  look();
  drawFile = sheaf(one('.sheaf', parcel), mode);
  one('[data-file-name]', parcel).textContent = next.name;
  one('[data-file-note]', parcel).textContent = sizeInWords(next.size);
  replay(parcel, 'landing');
  action.focus({ preventScroll: true });
  prepareDownload().catch(() => undefined);
}

/** Puts ciphertext in, for example from a link. */
export function fill(ciphertext: string): void {
  text.value = ciphertext;
  look();
  fit();
}

const AGAIN = 'That didn’t work. Reload the page and try it again.';
/** Everything stays as it was before. If it was the key, somebody can choose another one. */
function fail(words: string, error: unknown, isKey = mode === 'decrypt'): void {
  console.error(error);
  stage = 'input';
  isLocked = isKey;
  paint();
  say(words, 'bad');
  replay(paper, 'shaken');
}

/** The key for this task: that of the receiver, or the own one. Returns nothing if somebody doesn't choose one. */
async function findKey(isQuiet: boolean): Promise<string | undefined> {
  if (mode === 'encrypt' && receiver) return receiver.key;
  return (await ensureKey(mode, isQuiet)) ? getXipherSecret() : undefined;
}

/* Texts */

async function runText(key: string): Promise<void> {
  const input = text.value;
  let output: string;
  [stage, isLocked] = ['busy', false];
  paint();
  try {
    output = mode === 'encrypt' ? await encryptStr(key, input.trim()) : await decryptStr(key, joinLines(input));
  } catch (error) {
    fail(mode === 'encrypt' ? 'That didn’t work. Is the link that you opened complete?' : 'Your key doesn’t open this. It was encrypted for another key, or a part of it is missing.', error);
    return;
  }
  if (mode === 'encrypt') {
    const link = `${here()}#${output}`;
    result = link.length <= LONGEST_LINK ? link : output;
  } else {
    result = output;
  }
  wave(mode === 'encrypt' ? 'locked' : 'open', action);
  // The lock closes first, and then the button changes.
  setTimeout(
    () => {
      if (!result) return;
      stage = 'done';
      paint();
      say(...outcome());
      // On a phone, it may be below the edge of the screen.
      action.scrollIntoView({ block: 'nearest', behavior: calm.matches ? 'instant' : 'smooth' });
    },
    calm.matches ? 0 : 560,
  );
  await unveil(text, veil, () => {
    glide(paper, () => {
      text.value = result;
      paper.dataset.content = mode === 'encrypt' ? 'cipher' : 'plain';
      fit();
    });
  });
}

function outcome(): [string, Tone] {
  if (mode === 'decrypt') return ['Decrypted, right here in your browser.', 'good'];
  const [what, name] = [result.startsWith('http') ? 'the link' : 'all of it', receiver?.name];
  if (!receiver) return [`Encrypted. Copy ${what} and keep it wherever you like. Your key opens it again.`, 'good'];
  return [`Encrypted${name ? ` for ${name}` : ''}. Copy ${what} and send it back.`, 'good'];
}

/* Files */

function fileOutcome({ isDownload }: Target): string {
  if (mode === 'decrypt') return isDownload ? 'Decrypted. The file is in your downloads.' : 'Decrypted, right here in your browser.';
  if (!receiver) return isDownload ? 'Encrypted. The file is in your downloads, and your key opens it again.' : 'Encrypted. Your key opens this file again.';
  const to = receiver.name ? ` to ${receiver.name}` : ' back';
  return isDownload ? `Encrypted. The file is in your downloads. Now send it${to}.` : `Encrypted. Now send this file${to}.`;
}

/** Says what went wrong. Not every problem is one of the key. */
async function failFile(input: File, target: Target, error: unknown): Promise<void> {
  const isReadable = await input.slice(0, 1).arrayBuffer().then(
    () => true,
    () => false,
  );
  if (target.isBroken()) fail(target.isDownload ? 'The download stopped before it was complete.' : 'The file could not be saved. Is there enough room for it?', error, false);
  else if (!isReadable) fail('The file has changed or moved in the meantime. Start over and choose it again.', error, false);
  else if (mode === 'decrypt') fail('Your key doesn’t open this file. It was encrypted for another key, or it is damaged.', error);
  else fail(receiver ? 'That didn’t work. Is the link that you opened complete?' : AGAIN, error);
}

async function runFile(key: string, input: File, target: Target): Promise<void> {
  const isEncrypting = mode === 'encrypt';
  const clean = async (): Promise<void> => {
    await target.output.abort().catch(() => undefined);
    await target.drop().catch(() => undefined);
  };
  // Somebody has taken another file in the meantime.
  if (file !== input) return clean();
  [stage, isLocked] = ['busy', false];
  paint();
  line.style.setProperty('--progress', '0');
  line.hidden = false;
  const report: TransferReport = (size, status) => {
    const progress = input.size ? Math.min(1, size / input.size) : 1;
    line.style.setProperty('--progress', String(progress));
    line.ariaValueNow = String(Math.floor(progress * 100));
    drawFile?.(status === 'COMPLETED' ? 1 : progress);
    if (status === 'PROCESSING') say(`${Math.floor(progress * 100)} % of ${sizeInWords(input.size)}`);
    if (status !== 'PROCESSING' && status !== 'CANCELLING') void finish(status);
  };
  const finish = async (status: TransferStatus): Promise<void> => {
    line.hidden = true;
    if (status !== 'COMPLETED') await clean();
    if (status === 'COMPLETED') {
      stage = 'done';
      paint();
      one('[data-file-name]', parcel).textContent = target.name;
      say(fileOutcome(target), 'good');
      wave(isEncrypting ? 'locked' : 'open', parcel);
    } else if (status === 'CANCELLED') {
      drawFile?.(0);
      stage = 'input';
      paint();
      say('Cancelled. Nothing was saved.');
    } else {
      drawFile?.(0);
      await failFile(input, target, status);
    }
  };
  transfer = isEncrypting ? new FileEncrypter(key, input, target.output, false, report) : new FileDecrypter(key, input, target.output, report);
  try {
    await transfer.start();
  } catch (error) {
    transfer = undefined;
    console.error(error);
    await finish('FAILED');
  }
}

/** Encrypts or decrypts what is there. Without a click, it never opens a dialog. */
export async function run(isQuiet = false): Promise<void> {
  const input = file;
  if (isChoosing || stage !== 'input' || (!input && !text.value.trim())) return;
  if (recipient) {
    const { link } = recipient;
    // Some browsers bring the text back after a reload, and then it would be the message.
    text.value = '';
    location.assign(link);
    return;
  }
  isChoosing = true;
  try {
    const key = await findKey(isQuiet);
    if (!key) return;
    const isEncrypting = mode === 'encrypt';
    const target = input && (await chooseTarget(isEncrypting ? `${input.name}.xipher` : input.name.replace(/\.xipher$/, '') || 'decrypted', isEncrypting));
    // From here on, the panel shows that it is busy.
    void (input && target ? runFile(key, input, target) : runText(key));
  } catch (error) {
    fail(AGAIN, error, false);
  } finally {
    isChoosing = false;
  }
}

/* What people do */

form.addEventListener('submit', (event) => {
  event.preventDefault();
  if (stage !== 'done') void run();
  else
    navigator.clipboard.writeText(result).then(
      () => confirmOn(action),
      () => {
        text.select();
        showToast('Your browser doesn’t allow that. Copy the marked text yourself.', 'error');
      },
    );
});
text.addEventListener('input', () => {
  look();
  fit();
});
text.addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' || !(event.metaKey || event.ctrlKey)) return;
  event.preventDefault();
  if (stage === 'input') void run();
});
pick.addEventListener('click', () => picker.click());
reset.addEventListener('click', () => (isRunning() ? void transfer?.cancel() : startOver()));
otherKey.addEventListener('click', async () => {
  if (await chooseKey('decrypt')) await run();
});
share.addEventListener('click', () => {
  const isLink = mode === 'encrypt' && result.startsWith('http');
  navigator.share(isLink ? { url: result } : { text: result }).catch(() => undefined);
});
picker.addEventListener('change', () => {
  const [chosen] = picker.files ?? [];
  if (chosen) take(chosen);
});
new ResizeObserver(() => fit()).observe(paper);

/** Files can come from a drop anywhere on the page, or from the clipboard. */
function receive({ files, items }: DataTransfer): void {
  if (isRunning() || document.querySelector('dialog[open]')) return;
  if ([...items].some((item) => item.webkitGetAsEntry?.()?.isDirectory)) showToast('That is a folder. Pack it into a ZIP file first.', 'info');
  else if (files.length > 1) showToast('One file at a time. Pack them into a ZIP file first.', 'info');
  else if (files[0]) {
    document.dispatchEvent(new Event('xipher-work'));
    take(files[0]);
  }
}
const hasFiles = (event: DragEvent): boolean => Boolean(event.dataTransfer?.types.includes('Files'));
const drag = (isOn: boolean): void => void document.documentElement.classList.toggle('dragging', isOn);
addEventListener('dragover', (event) => {
  if (!hasFiles(event)) return;
  event.preventDefault();
  drag(true);
});
addEventListener('dragleave', ({ relatedTarget }) => {
  if (!relatedTarget) drag(false);
});
addEventListener('drop', (event) => {
  drag(false);
  if (!hasFiles(event)) return;
  event.preventDefault();
  receive(event.dataTransfer!);
});
addEventListener('paste', ({ clipboardData, target }) => {
  if (clipboardData?.files.length && !clipboardData.types.includes('text/plain') && !(target as Element).closest?.('dialog')) receive(clipboardData);
});
addEventListener('beforeunload', (event) => {
  if (isRunning()) event.preventDefault();
});

/* Somebody who signs in to get their key leaves the page. The ciphertext waits for them. What they have typed doesn't. */

document.addEventListener('xipher-away', () => {
  if (stage === 'input' && mode === 'decrypt' && !file) sessionStorage.setItem(PENDING, text.value);
});
export function takePending(): string | null {
  const ciphertext = sessionStorage.getItem(PENDING);
  sessionStorage.removeItem(PENDING);
  return ciphertext;
}

/** Everything is encrypted for this person from now on. */
export function setReceiver(key: string, name: string): void {
  receiver = { key, name };
  look();
}

export const isBusy = isRunning;
look();
