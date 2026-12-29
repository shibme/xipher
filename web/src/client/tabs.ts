import { all, center, slide } from './dom.ts';

type System = 'mac' | 'windows' | 'linux';

function currentSystem(): System {
  const { userAgentData, platform } = navigator as Navigator & { userAgentData?: { platform: string } };
  const name = (userAgentData?.platform || platform || '').toLowerCase();
  return /mac|iphone|ipad/.test(name) ? 'mac' : name.includes('win') ? 'windows' : 'linux';
}

/** The tab that fits to the computer of the reader. */
const PREFERRED: Record<System, string[]> = { mac: ['Homebrew'], windows: ['Windows'], linux: ['Linux and macOS'] };

/** Marks one of several tabs as chosen. What happens to the panels is up to the page. */
export function choose(tab: HTMLElement, focus = false): void {
  const list = tab.parentElement!;
  for (const item of all('[role=tab]', list)) {
    const isChosen = item === tab;
    item.setAttribute('aria-selected', String(isChosen));
    item.tabIndex = isChosen ? 0 : -1;
  }
  slide(list);
  center(list, tab);
  if (focus) tab.focus({ preventScroll: true });
}

/** Shows the panel of a tab. Others may want to know, so there is an event for it. */
export function select(tab: HTMLElement, focus = false): void {
  choose(tab, focus);
  for (const item of all('[role=tab]', tab.parentElement!)) {
    const panel = document.getElementById(item.getAttribute('aria-controls')!)!;
    panel.classList.toggle('shown', item === tab);
    panel.classList.toggle('gone', item !== tab);
  }
  tab.dispatchEvent(new CustomEvent('xipher-tab', { bubbles: true }));
}

/** Arrow keys walk through a row of tabs. */
export function walk(event: KeyboardEvent, tabs: HTMLElement[]): HTMLElement | undefined {
  const index = tabs.indexOf(event.target as HTMLElement);
  const next = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: -1 }[event.key];
  if (next === undefined || index < 0) return undefined;
  event.preventDefault();
  return tabs.at(next % tabs.length);
}

export function setUpTabs(inside: ParentNode = document): void {
  const preferred = PREFERRED[currentSystem()];
  for (const group of all('[data-tabs]', inside)) {
    const list = group.querySelector<HTMLElement>('[role=tablist]')!;
    const tabs = all('[role=tab]', list);
    list.addEventListener('click', ({ target }) => {
      const tab = (target as Element).closest<HTMLElement>('[role=tab]');
      if (tab) select(tab);
    });
    list.addEventListener('keydown', (event) => {
      const next = walk(event, tabs);
      if (next) select(next, true);
    });
    const fitting = tabs.find(({ textContent }) => preferred.includes(textContent?.trim() ?? ''));
    if (fitting && fitting !== tabs[0]) select(fitting);
  }
}

/** Opens the tab that contains an element, for links into it. */
export function openTabAround(element: Element): void {
  const panel = element.closest('.tab-panel');
  const tab = panel && document.getElementById(panel.getAttribute('aria-labelledby')!);
  if (tab) select(tab);
}
