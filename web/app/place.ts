/** The start of the site, wherever somebody has put it. All scripts lie two folders below it. */
export const root = new URL('../../', import.meta.url);

/** The address of the app without anything behind it, for links. */
export const here = (): string => location.origin + location.pathname.replace(/index\.html$/, '');
