/** The address of a heading without an anchor. The page is built with it, and the browser finds headings in the Markdown with it. */
export const slug = (text: string): string =>
  text
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .trim()
    .replace(/\s+/g, '-');

/** A mark in the Markdown that gives the next heading its address. */
export const ANCHOR = /^<a id="([\w-]+)"><\/a>\s*$/;
