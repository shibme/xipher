import { calm } from '../src/client/dom.ts';
import { placeToasts } from './toast.ts';

const LEAVING = 170;
const timers = new WeakMap<HTMLDialogElement, number>();

export function openDialog(dialog: HTMLDialogElement): void {
  clearTimeout(timers.get(dialog));
  dialog.classList.remove('leaving');
  if (!dialog.open) dialog.showModal();
  placeToasts();
}

/** Lets a dialog fade out before it is gone. */
export function closeDialog(dialog: HTMLDialogElement, whenGone?: () => void): void {
  if (!dialog.open || dialog.classList.contains('leaving')) return;
  dialog.classList.add('leaving');
  placeToasts();
  timers.set(
    dialog,
    window.setTimeout(
      () => {
        dialog.classList.remove('leaving');
        dialog.close();
        whenGone?.();
      },
      calm.matches ? 0 : LEAVING,
    ),
  );
}

/** Calls something when somebody wants to get out of a dialog: with Esc, the back gesture of a phone or a click next to it. */
export function onLeave(dialog: HTMLDialogElement, leave: () => void): void {
  dialog.addEventListener('cancel', (event) => {
    // Pickers for files inside of a dialog say this, too.
    if (event.target !== dialog) return;
    event.preventDefault();
    leave();
  });
  // Somebody who only lets go of the mouse there may have marked a text.
  let isPressedOutside = false;
  dialog.addEventListener('pointerdown', ({ target }) => (isPressedOutside = target === dialog));
  dialog.addEventListener('click', ({ target }) => {
    if (target === dialog && isPressedOutside) leave();
  });
}

/**
 * The code for credential providers shows and hides its dialog with `hidden`. This makes a real dialog of it, which
 * keeps the focus inside and everything else out of reach.
 */
export function obeyHidden(dialog: HTMLDialogElement, leaveButton: HTMLElement): void {
  Object.defineProperty(dialog, 'hidden', {
    get: () => !dialog.open || dialog.classList.contains('leaving'),
    set: (isHidden: boolean) => (isHidden ? closeDialog(dialog) : openDialog(dialog)),
  });
  dialog.addEventListener('cancel', (event) => {
    event.preventDefault();
    leaveButton.click();
  });
}
