import { calm } from './dom.ts';

/* Light and dark. Without a choice, the page follows the system. */
const root = document.documentElement;
const prefersDark = matchMedia('(prefers-color-scheme: dark)');
const isDark = (): boolean => (root.dataset.theme ? root.dataset.theme === 'dark' : prefersDark.matches);

type Theme = 'light' | 'dark';

function remember(theme?: Theme): void {
  try {
    if (theme) localStorage.setItem('theme', theme);
    else localStorage.removeItem('theme');
  } catch {
    // Some browsers don't let pages remember anything. The choice is good for this page then.
  }
}

/** The bar of the browser gets the color of the page, too. */
function paintBrowser(): void {
  const color = isDark() ? '#0b0e14' : '#f4f6fa';
  for (const meta of document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]')) meta.content = color;
}

/** The other colors spread out from the button that somebody has pressed. */
export function switchTheme(button: HTMLElement): void {
  const theme = isDark() ? 'light' : 'dark';
  // Whoever wants the same as the system goes on following it.
  remember((theme === 'dark') === prefersDark.matches ? undefined : theme);
  const apply = (): void => {
    root.dataset.theme = theme;
    paintBrowser();
  };
  if (!document.startViewTransition || calm.matches) {
    apply();
    return;
  }
  const { left, top, width, height } = button.getBoundingClientRect();
  const [x, y] = [left + width / 2, top + height / 2];
  root.style.setProperty('--reveal-x', `${x}px`);
  root.style.setProperty('--reveal-y', `${y}px`);
  root.style.setProperty('--reveal-r', `${Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y))}px`);
  root.classList.add('switching');
  const change = document.startViewTransition(apply);
  // If somebody presses the button again, the next change replaces this one.
  change.ready.catch(() => undefined);
  void change.finished.finally(() => root.classList.remove('switching'));
}

if (root.dataset.theme) paintBrowser();
