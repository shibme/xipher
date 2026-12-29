import type { IconName } from '../src/icons.ts';
import { iconMarkup } from '../src/client/symbols.ts';

type Kind = 'success' | 'error' | 'info';
const SYMBOLS: Record<Kind, IconName> = { success: 'check', error: 'warning', info: 'info' };

const region = document.querySelector<HTMLElement>('.toasts')!;

/** Dialogs cover everything else, so messages have to be inside of the one on top. */
export function placeToasts(): void {
  const host = [...document.querySelectorAll('dialog[open]:not(.leaving)')].at(-1) ?? document.body;
  if (region.parentElement !== host) host.append(region);
}

/** Says something at the edge of the page. Problems stay longer. */
export function showToast(text: string, kind: Kind = 'info', duration = kind === 'error' ? 6000 : 3200): void {
  placeToasts();
  while (region.children.length > 2) region.firstElementChild!.remove();
  const toast = document.createElement('button');
  toast.type = 'button';
  toast.className = `toast ${kind}`;
  toast.title = 'Close';
  toast.innerHTML = `${iconMarkup(SYMBOLS[kind])}<span></span>`;
  toast.querySelector('span')!.textContent = text;
  region.append(toast);
  const leave = (): void => {
    toast.classList.add('leaving');
    setTimeout(() => toast.remove(), 260);
  };
  const timer = setTimeout(leave, Math.max(duration, 2000 + text.length * 45));
  toast.addEventListener('click', () => {
    clearTimeout(timer);
    leave();
  });
}
