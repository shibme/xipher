import { one } from '../src/client/dom.ts';
import { closeDialog, onLeave, openDialog } from './dialogs.ts';

const SECONDS = 3;

/**
 * Says where the browser goes next, and gives a moment to stay. Returns `redirecting` as soon as it leaves, and
 * `cancelled` if somebody wants to stay.
 */
export function redirectWithCancel(target: string, label: string, onCancel?: () => void, host = ''): Promise<'redirecting' | 'cancelled'> {
  const dialog = one<HTMLDialogElement>('#leave');
  const name = document.createElement('bdi');
  name.textContent = host;
  one('h2', dialog).replaceChildren(label.replace(/^Redirecting to\s*$/, 'Next stop: '), name);
  dialog.classList.remove('going');
  openDialog(dialog);
  return new Promise((resolve) => {
    const finish = new AbortController();
    const go = (): void => {
      clearTimeout(timer);
      finish.abort();
      dialog.classList.add('going');
      location.replace(target);
      resolve('redirecting');
    };
    const stay = (): void => {
      clearTimeout(timer);
      finish.abort();
      closeDialog(dialog);
      onCancel?.();
      resolve('cancelled');
    };
    const timer = setTimeout(go, SECONDS * 1000);
    one('[data-do=leave-now]', dialog).addEventListener('click', go, finish);
    one('[data-do=leave-cancel]', dialog).addEventListener('click', stay, finish);
    dialog.addEventListener('xipher-leave', stay, finish);
  });
}

onLeave(one<HTMLDialogElement>('#leave'), () => one('#leave').dispatchEvent(new Event('xipher-leave')));
