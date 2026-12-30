/** Markup that is safe to insert as it is. Everything else is escaped by `html`. */
export class Html {
  readonly value: string;
  constructor(value: string) {
    this.value = value;
  }
  toString(): string {
    return this.value;
  }
}

type Value = Html | string | number | false | null | undefined | readonly Value[];

const ENTITIES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' };
const LETTERS: Record<string, string> = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'", '&#x27;': "'" };

export const escape = (text: string): string => text.replace(/[&<>"]/g, (letter) => ENTITIES[letter]!);

export const raw = (value: string): Html => new Html(value);

function render(value: Value): string {
  if (value === false || value === null || value === undefined) return '';
  if (value instanceof Html) return value.value;
  if (Array.isArray(value)) return value.map(render).join('');
  return escape(String(value));
}

/** Tagged template for markup. Inserted text is escaped, inserted `Html` is not. */
export function html(strings: TemplateStringsArray, ...values: Value[]): Html {
  return new Html(strings.reduce((markup, part, index) => markup + render(values[index - 1]) + part));
}

/** Text without tags, for the search and for descriptions. */
export const plain = (markup: string): string =>
  markup
    .split(/<[^>]+>/)
    .join('')
    .replace(/&(?:amp|lt|gt|quot|#39|#x27);/g, (entity) => LETTERS[entity]!)
    .replace(/\s+/g, ' ')
    .trim();
