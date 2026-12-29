/** Runs before the page is drawn, so that it never flashes in the wrong colors or shows the wrong view. */
import { PENDING, readAddress } from './address.ts';

const root = document.documentElement;
root.classList.add('js');
let isPending = false;
try {
  const theme = localStorage.getItem('theme');
  if (theme === 'light' || theme === 'dark') root.dataset.theme = theme;
  isPending = Boolean(sessionStorage.getItem(PENDING));
} catch {
  // Some browsers don't let pages remember anything. Then the page follows the system.
}
if (root.dataset.page === 'home') {
  const address = readAddress(location);
  if (address.view === 'resolve') location.replace(`resolve/?xu=${encodeURIComponent(address.address)}`);
  root.dataset.view = address.view === 'resolve' ? 'send' : address.view === 'self' && isPending ? 'open' : address.view;
}
