import { escape } from './html.ts';

const span = (kind: string, text: string): string => `<span class="t-${kind}">${escape(text)}</span>`;

const SHELL = new RegExp(
  [
    '(?<comment>(?<=^|\\s)#.*)',
    '(?<string>"(?:[^"\\\\]|\\\\.)*"|\'[^\']*\')',
    '(?<variable>\\$\\{?\\w+\\}?|<[A-Za-z]\\w*>)',
    '(?<operator>\\|\\||&&|\\$\\(|[|;<>()\\\\])',
    '(?<word>[^\\s"\'|;<>()\\\\$&]+)',
    '(?<other>\\s+|.)',
  ].join('|'),
  'g',
);

/** Commands, options and values. General highlighters only know the words that belong to the shell itself. */
export function shell(code: string): string {
  let continued = false;
  const markup = code
    .split('\n')
    .map((line) => {
      let command = !continued;
      let target = false;
      continued = line.endsWith('\\');
      return [...line.matchAll(SHELL)]
        .map(({ 0: text, groups = {} }) => {
          if (groups.comment) return span('comment', text);
          if (groups.string) {
            command = false;
            return span('string', text);
          }
          if (groups.variable) {
            command = false;
            return span('variable', text);
          }
          if (groups.operator) {
            command = /[|;(]$|&&$/.test(text);
            target = /[<>]/.test(text);
            return span('operator', text);
          }
          if (!groups.word) return escape(text);
          if (target) {
            target = false;
            return escape(text);
          }
          if (command && /^\w+=/.test(text)) return span('variable', text);
          if (command) {
            command = text === 'sudo';
            return span('command', text);
          }
          return text.startsWith('-') && text !== '-' ? span('option', text) : escape(text);
        })
        .join('');
    })
    .join('\n');
  return markKeys(markup);
}

const KEYS = { XSK: 'secret', XPK: 'public', XCT: 'cipher' } as const;

/** Keys and ciphertext look the same everywhere: secret ones, public ones and what they encrypt. */
export const markKeys = (markup: string): string =>
  markup.replace(/(XSK|XPK|XCT)_[A-Z0-9]*(?:\.{3}|…)?/g, (text, kind: keyof typeof KEYS) => `<span class="k-${KEYS[kind]}">${text}</span>`);
