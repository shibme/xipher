const waiting = new WeakMap<HTMLElement, { timer: number; before?: string }>();

/** Lets a button say for a moment that it has done its work. */
export function confirmOn(button: HTMLElement, words = 'Copied'): void {
  const label = button.querySelector('span');
  const known = waiting.get(button);
  clearTimeout(known?.timer);
  const before = known?.before ?? label?.textContent ?? undefined;
  button.classList.add('done');
  if (label) label.textContent = words;
  const timer = window.setTimeout(() => {
    waiting.delete(button);
    button.classList.remove('done');
    if (label && before && label.textContent === words) label.textContent = before;
  }, 1800);
  waiting.set(button, { timer, before });
}

/** Copies a text, and lets the button say so. */
export async function copy(button: HTMLElement, text: string | Promise<string>): Promise<void> {
  await navigator.clipboard.writeText(await text);
  confirmOn(button);
}
