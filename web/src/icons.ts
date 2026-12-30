import { html, raw, type Html } from './html.ts';

/** Line icons on a grid of 24 by 24. */
const PATHS = {
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  back: '<path d="M19 12H5M11 6l-6 6 6 6"/>',
  atom: '<circle cx="12" cy="12" r="1.4"/><ellipse cx="12" cy="12" rx="9.5" ry="3.9"/><ellipse cx="12" cy="12" rx="9.5" ry="3.9" transform="rotate(60 12 12)"/><ellipse cx="12" cy="12" rx="9.5" ry="3.9" transform="rotate(120 12 12)"/>',
  book: '<path d="M5 4.5A1.5 1.5 0 0 1 6.5 3H19v18H6.5A1.5 1.5 0 0 1 5 19.5z"/><path d="M5 18.5A1.5 1.5 0 0 1 6.5 17H19M9 7.5h6M9 11h4"/>',
  branch: '<circle cx="6.5" cy="5.5" r="2.5"/><circle cx="6.5" cy="18.5" r="2.5"/><circle cx="17.5" cy="8.5" r="2.5"/><path d="M6.5 8v8M17.5 11c0 3.5-4 3.7-7 4.5"/>',
  browser: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="M3 9h18M6.2 6.8h.01M8.8 6.8h.01"/>',
  building: '<path d="M5 21V4.5A1.5 1.5 0 0 1 6.5 3h7A1.5 1.5 0 0 1 15 4.5V21M15 10h2.5A1.5 1.5 0 0 1 19 11.5V21M3 21h18M8.3 7h3.4M8.3 11h3.4M8.3 15h3.4"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  chevron: '<path d="m6 9.5 6 6 6-6"/>',
  chip: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M10 10h4v4h-4zM9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
  clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5.2l3.4 2"/>',
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  code: '<path d="m8.5 7-5 5 5 5M15.5 7l5 5-5 5"/>',
  copy: '<rect x="8.5" y="8.5" width="12" height="12" rx="2"/><path d="M15.5 8.5v-3a2 2 0 0 0-2-2h-8a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h3"/>',
  cube: '<path d="m12 3 8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9"/>',
  dice: '<rect x="4" y="4" width="16" height="16" rx="3.5"/><path stroke-width="2.7" d="M8.5 8.5h.01M15.5 8.5h.01M12 12h.01M8.5 15.5h.01M15.5 15.5h.01"/>',
  download: '<path d="M12 4v11M7 10.5l5 5 5-5M4.5 20h15"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  file: '<path d="M6 3h8l5 5v13H6zM14 3v5h5"/>',
  fingerprint: '<path d="M12 10.5v3.2c0 2.6.5 4.7 1.4 6.8M8.6 19.5c-.8-1.8-1.2-3.8-1.2-6v-1.6a4.6 4.6 0 0 1 9.2 0v1.2c0 1.7.3 3.2.8 4.6M4.6 15.6c-.2-1-.3-2-.3-3v-.9a7.7 7.7 0 0 1 12-6.4M18.8 8.4c.6 1 .9 2.1.9 3.3v1.4M6.6 5.4"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2.8v2.6M12 18.6v2.6M2.8 12h2.6M18.6 12h2.6M5.5 5.5l1.8 1.8M16.7 16.7l1.8 1.8M5.5 18.5l1.8-1.8M16.7 7.3l1.8-1.8"/><circle cx="12" cy="12" r="6.6"/>',
  globe: '<circle cx="12" cy="12" r="8.8"/><path d="M3.2 12h17.6M12 3.2c2.4 2.5 3.6 5.5 3.6 8.8s-1.2 6.3-3.6 8.8c-2.4-2.5-3.6-5.5-3.6-8.8s1.2-6.3 3.6-8.8z"/>',
  help: '<circle cx="12" cy="12" r="8.8"/><path d="M9.4 9.3a2.7 2.7 0 1 1 3.9 2.6c-.9.5-1.3 1-1.3 2M12 16.8h.01"/>',
  hide: '<path d="M4 4l16 16M9.9 5.8A9 9 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 0 1-3 3.7M6.2 7.6A17 17 0 0 0 2.5 12s3.5 6.5 9.5 6.5a9 9 0 0 0 4.2-1M10 10a2.8 2.8 0 0 0 4 4"/>',
  idea: '<path d="M9 17.5c0-2.5-3-3.8-3-7.5a6 6 0 0 1 12 0c0 3.7-3 5-3 7.5zM9.5 21h5"/>',
  info: '<circle cx="12" cy="12" r="8.8"/><path d="M12 11.3v5M12 7.8h.01"/>',
  key: '<circle cx="8" cy="15.5" r="4.5"/><path d="m11.3 12.3 8.2-8.3M16 7.5l3 3M13.5 10l2 2"/>',
  laptop: '<rect x="4.8" y="5" width="14.4" height="10" rx="1.6"/><path d="M2.5 18.8h19"/>',
  link: '<path d="M10 14a4 4 0 0 0 5.7 0l3.2-3.2a4 4 0 0 0-5.7-5.7L12 6.3M14 10a4 4 0 0 0-5.7 0l-3.2 3.2a4 4 0 0 0 5.7 5.7l1.2-1.2"/>',
  list: '<path d="M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01"/>',
  lock: '<path class="shackle" d="M8 11V7.5a4 4 0 0 1 8 0V11"/><rect x="5" y="11" width="14" height="9.5" rx="2"/><path d="M12 14.5v2.5"/>',
  moon: '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z"/>',
  offline: '<path d="M3 3.5l18 17M5.5 12.4a9.6 9.6 0 0 1 4-2.2M2.5 8.8a14.6 14.6 0 0 1 4-2.6M10.7 5a14.6 14.6 0 0 1 10.8 3.8M14.8 10.6c1.4.4 2.6 1 3.7 1.8M8.8 16a5 5 0 0 1 5.9-.4M12 19.5h.01"/>',
  password: '<rect x="2.8" y="7" width="18.4" height="10" rx="2.6"/><path stroke-width="2.6" d="M7.5 12h.01M12 12h.01M16.5 12h.01"/>',
  pencil: '<path d="m4 20 .8-4L16 4.8a1.7 1.7 0 0 1 2.4 0l.8.8a1.7 1.7 0 0 1 0 2.4L8 19.2zM14 7l3 3"/>',
  people: '<circle cx="9" cy="8.5" r="3.6"/><path d="M2.5 19.5c.6-3.5 3.2-5.3 6.5-5.3s5.9 1.8 6.5 5.3M16 5.2a3.6 3.6 0 0 1 0 6.6M18 14.6c1.9.8 3.1 2.4 3.5 4.9"/>',
  person: '<circle cx="12" cy="8" r="4"/><path d="M4.5 20.5c.8-4 3.8-6 7.5-6s6.7 2 7.5 6"/>',
  phone: '<rect x="7" y="2.8" width="10" height="18.4" rx="2.4"/><path d="M11 18.2h2"/>',
  play: '<path d="M7 4.5v15l12-7.5z"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  refresh: '<path d="M19.5 8A8.3 8.3 0 0 0 4.2 9.6M4.5 16a8.3 8.3 0 0 0 15.3-1.6M20 3.5V8.4h-4.9M4 20.5v-4.9h4.9"/>',
  robot: '<rect x="4.5" y="8" width="15" height="11" rx="2.5"/><path d="M12 8V4.5M9 13v1.5M15 13v1.5M2 12.5v3M22 12.5v3"/><circle cx="12" cy="3.7" r=".8"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5 5"/>',
  server: '<rect x="3.5" y="4" width="17" height="6.5" rx="1.5"/><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.5"/><path d="M7 7.25h.01M7 16.75h.01M11 7.25h6M11 16.75h6"/>',
  share: '<path d="M12 15.5V4M7.5 8 12 3.5 16.5 8M7 11.5H5.5V20.5h13v-9H17"/>',
  shield: '<path d="M12 3 4.5 6v5.5c0 4.6 3 8 7.5 9.5 4.5-1.5 7.5-4.9 7.5-9.5V6z"/><path d="m8.8 12 2.3 2.3 4.3-4.5"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="m7 9.5 3 2.5-3 2.5M12.5 15H17"/>',
  up: '<path d="M12 19V5M6 11l6-6 6 6"/>',
  warning: '<path d="M12 4 2.8 19.5h18.4zM12 10v4.2M12 16.8h.01"/>',
  wifi: '<path d="M2.5 8.8a14.6 14.6 0 0 1 19 0M5.5 12.4a9.9 9.9 0 0 1 13 0M8.8 16a5 5 0 0 1 6.4 0M12 19.5h.01"/>',
} as const;

export type IconName = keyof typeof PATHS;

export const isIcon = (name: string): name is IconName => name in PATHS;

export const icon = (name: IconName, className = ''): Html =>
  html`<svg class="icon${className && ` ${className}`}" viewBox="0 0 24 24" aria-hidden="true">${raw(PATHS[name])}</svg>`;

/** For scripts that need an icon later than the page. */
export const iconPath = (name: IconName): string => PATHS[name];

export const github = (): Html =>
  html`<svg class="icon solid" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 .3a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2c-3.3.7-4-1.6-4-1.6-.6-1.4-1.4-1.8-1.4-1.8-1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1.1 1.9 2.9 1.3 3.5 1 .1-.8.4-1.3.8-1.6-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2 0-.4-.5-1.6.2-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0c2.3-1.5 3.3-1.2 3.3-1.2.7 1.6.2 2.8.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.5.4.9 1 .9 2.2v3.3c0 .3.1.7.8.6A12 12 0 0 0 12 .3"/></svg>`;

/**
 * The X with the keyhole, in two halves that can move. The left one reaches a little below the right one, or there would
 * be a thin line between them. The gradient needs a name of its own each time, because a page shows the logo more than once.
 */
export const logo = (id: string, className = ''): Html =>
  html`<svg class="logo${className && ` ${className}`}" viewBox="2 2 16 16" aria-hidden="true"><defs><linearGradient id="logo-${id}" gradientUnits="userSpaceOnUse" x1="2" y1="2" x2="18" y2="18"><stop offset=".25" stop-color="#00ddff"/><stop offset=".75" stop-color="#0044ff"/></linearGradient></defs><g fill="url(#logo-${id})"><path class="half left" d="M2 2H7L10 7H10.25V8.016A2 2 0 0 0 9.23 11.85L8 18H2L6 10Z"/><path class="half right" d="M10 7L13 2H18L14 10L18 18H12L10.77 11.85A2 2 0 0 0 10 8Z"/></g></svg>`;
