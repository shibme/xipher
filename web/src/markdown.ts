import { Marked, type Token, type Tokens } from 'marked';
import { highlight } from './highlight.ts';
import { escape, html, plain, raw, type Html } from './html.ts';
import { icon, type IconName } from './icons.ts';
import { ANCHOR, slug } from './slug.ts';

/** A heading with everything below it, down to the next heading of the same kind. */
export interface Section {
  id: string;
  title: string;
  level: number;
  heading: Html;
  body: Html;
  text: string;
  codes: Tokens.Code[];
  /** What the rows of its tables are about, and what they say. */
  rows: [name: string, text: string][];
  /** What others call it. Only the search knows these words. */
  also: string[];
  children: Section[];
}

export interface Document {
  title: string;
  /** What this is about, in one paragraph. */
  lead: Html;
  /** The table at the start: what somebody wants, and where to go. */
  tasks: { want: string; target: string; name: string }[];
  parts: Section[];
}

/** Draws a figure and says how many of the tokens after it belong to it. */
export type Widget = (following: Token[]) => { markup: Html; used: number };

const ALERTS: Record<string, { title: string; icon: IconName }> = {
  note: { title: 'Good to know', icon: 'idea' },
  tip: { title: 'Tip', icon: 'check' },
  warning: { title: 'Watch out', icon: 'warning' },
};

const LANGUAGES: Record<string, string> = { bash: 'Shell', powershell: 'PowerShell', go: 'Go', rust: 'Rust', javascript: 'JavaScript', html: 'HTML', json: 'JSON', yaml: 'YAML', ini: 'INI', c: 'C', text: 'Text' };

export const codeBlock = (code: string, language = 'text'): Html => {
  const name = LANGUAGES[language];
  if (!name) throw new Error(`Nobody knows the language "${language}"`);
  return html`<figure class="code" data-language="${language}"><figcaption>${name}</figcaption><pre tabindex="0"><code>${highlight(code, language)}</code></pre><button class="copy" type="button" aria-label="Copy">${icon('copy')}${icon('check')}</button></figure>`;
};

export interface Tab {
  title: string;
  body: Html;
  icon?: IconName;
}

/** Without JavaScript and on paper, all panels are shown with their titles. */
export const tabs = (name: string, items: Tab[], label: string, first = 0): Html => html`<div class="tabs" data-tabs>
<div class="tab-list slide" role="tablist" aria-label="${label}" data-slide>${items.map(({ title, icon: symbol }, index) => html`<button type="button" role="tab" id="${name}-tab-${index}" aria-controls="${name}-panel-${index}" aria-selected="${index === first ? 'true' : 'false'}"${index !== first && raw(' tabindex="-1"')}>${symbol && icon(symbol)}${title}</button>`)}</div>
${items.map(({ title, body }, index) => html`<div class="tab-panel${first > 0 && (index === first ? ' shown' : ' gone')}" role="tabpanel" id="${name}-panel-${index}" aria-labelledby="${name}-tab-${index}"><p class="tab-title"><strong>${title}</strong></p>${body}</div>`)}
</div>`;

const marked = new Marked({
  renderer: {
    code: ({ text, lang }) => codeBlock(text, lang).value,
    // Short pieces, such as options, stay in one line. Long names break between their words.
    codespan: ({ text }) => {
      const markup = text.length < 31 ? escape(text) : escape(text).replace(/([./_-])(?=\w)|(?<=[a-z])(?=[A-Z])/g, '$1<wbr>');
      return `<code${text.length < 31 ? ' class="keep"' : ''}>${markup}</code>`;
    },
    link({ href, tokens }) {
      const external = /^https?:/.test(href);
      return html`<a href="${href}"${external && raw(' rel="noopener"')}>${raw(this.parser.parseInline(tokens))}</a>`.value;
    },
    table({ header, rows }) {
      // Lists of options look the same everywhere, so their names all get the same room.
      const isList = ['Option', 'Field', 'Parameter'].includes(header[0]?.text ?? '');
      const answers: Record<string, IconName> = { Yes: 'check', No: 'close' };
      const cell = ({ text, tokens }: Tokens.TableCell): string => {
        const answer = answers[text];
        return answer ? html`<span class="${text.toLowerCase()}">${icon(answer)}${text}</span>`.value : this.parser.parseInline(tokens);
      };
      const head = header.map((token) => (token.text ? `<th scope="col">${cell(token)}</th>` : '<td></td>')).join('');
      // On phones, a row becomes a card. Its first cell explains itself, and so does a description. The others need their title.
      const label = (index: number): string => (index > 0 && index < header.length - (isList ? 1 : 0) && header.length > 2 ? ` data-label="${escape(header[index]?.text.replaceAll('`', '') ?? '')}"` : '');
      const body = rows.map((row) => `<tr>${row.map((token, index) => `<td${label(index)}${token.text ? '' : ' class="nothing"'}>${cell(token)}</td>`).join('')}</tr>`).join('');
      return `<div class="table${isList ? ' fields' : ''}"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
    },
    list({ ordered, items }) {
      const entries = items.map((item) => `<li>${this.parser.parse(item.tokens)}</li>`).join('');
      return ordered ? `<ol class="steps">${entries}</ol>` : `<ul>${entries}</ul>`;
    },
    blockquote({ tokens }) {
      const markup = this.parser.parse(tokens);
      const [, kind = ''] = markup.match(/^<p>\[!(\w+)\]\s*/) ?? [];
      const alert = ALERTS[kind.toLowerCase()];
      if (!alert) return `<blockquote>${markup}</blockquote>`;
      return html`<div class="alert" data-kind="${kind.toLowerCase()}" role="note"><p class="alert-title">${icon(alert.icon)}${alert.title}</p>${raw(markup.replace(/^<p>\[!\w+\]\s*/, '<p>'))}</div>`.value;
    },
  },
});

const DIRECTIVE = /^<!--\s*(\/?\w+)(?::\s*([\s\S]*?))?\s*-->/;

export const renderToken = (token: Token): Html => raw(marked.parser([token]));

const tabTitle = (token: Token): string => {
  const [first, ...others] = token.type === 'paragraph' ? (token as Tokens.Paragraph).tokens : [];
  return first?.type === 'strong' && !others.length ? (first as Tokens.Strong).text : '';
};

/** Takes the anchors out of the tokens and gives them to the headings after them. */
function takeAnchors(tokens: Token[]): { tokens: Token[]; anchors: Map<Token, string> } {
  const anchors = new Map<Token, string>();
  let waiting = '';
  const left = tokens.filter((token) => {
    const [, id] = token.raw.trim().match(ANCHOR) ?? [];
    if (id) {
      if (waiting) throw new Error(`The anchor "${waiting}" belongs to nothing`);
      waiting = id;
      return false;
    }
    if (waiting && token.type !== 'space') {
      if (token.type !== 'heading') throw new Error(`The anchor "${waiting}" has no heading`);
      anchors.set(token, waiting);
      waiting = '';
    }
    return true;
  });
  return { tokens: left, anchors };
}

export function parseDocument(markdown: string, widgets: Record<string, Widget> = {}): Document {
  const ids = new Set<string>();
  let tabGroups = 0;

  function renderTabs(tokens: Token[]): Html {
    const items: { title: string; tokens: Token[] }[] = [];
    for (const token of tokens) {
      const title = tabTitle(token);
      if (title) items.push({ title, tokens: [] });
      else items.at(-1)?.tokens.push(token);
    }
    return tabs(`tabs-${++tabGroups}`, items.map((item) => ({ title: item.title, body: renderAll(item.tokens) })), 'Choose one');
  }

  function renderAll(tokens: Token[]): Html {
    const parts: Html[] = [];
    for (let index = 0; index < tokens.length; index++) {
      const token = tokens[index]!;
      const [, directive, argument = ''] = (token.type === 'html' && token.raw.match(DIRECTIVE)) || [];
      if (directive === 'tabs') {
        const end = tokens.findIndex((other, position) => position > index && other.type === 'html' && other.raw.includes('/tabs'));
        if (end < 0) throw new Error('A group of tabs has no end');
        parts.push(renderTabs(tokens.slice(index + 1, end)));
        index = end;
      } else if (directive === 'widget') {
        const widget = widgets[argument];
        if (!widget) throw new Error(`There is no widget "${argument}"`);
        const { markup, used } = widget(tokens.slice(index + 1).filter(({ type }) => type !== 'space'));
        parts.push(markup);
        for (let left = used; left > 0; ) if (tokens[++index]?.type !== 'space') left--;
      } else if (directive && directive !== 'also') {
        throw new Error(`Nobody knows what <!-- ${directive} --> means`);
      } else if (!directive) {
        parts.push(renderToken(token));
      }
    }
    return html`${parts}`;
  }

  function buildSections(tokens: Token[], level: number): Section[] {
    const starts = tokens.flatMap((token, index) => (token.type === 'heading' && (token as Tokens.Heading).depth === level ? [index] : []));
    return starts.map((start, position) => {
      const { tokens: inline } = tokens[start] as Tokens.Heading;
      const inside = tokens.slice(start + 1, starts[position + 1]);
      const firstChild = inside.findIndex(({ type }) => type === 'heading');
      const own = firstChild < 0 ? inside : inside.slice(0, firstChild);
      const heading = raw(marked.Parser.parseInline(inline));
      const title = plain(heading.value);
      const id = anchors.get(tokens[start]!) ?? slug(title);
      if (ids.has(id)) throw new Error(`Two headings have the address "${id}"`);
      ids.add(id);
      const next = inside.find(({ type }) => type === 'heading') as Tokens.Heading | undefined;
      if (next && next.depth !== level + 1) throw new Error(`"${next.text}" skips a level below "${title}"`);
      return {
        id,
        title,
        level,
        heading,
        body: renderAll(own),
        text: plain(own.map((token) => (token.type === 'html' || token.type === 'table' ? '' : marked.parser([token]).replace(/<figcaption>.*?<\/figcaption>/g, '').replace(/<\/(p|li|figure)>/g, ' '))).join(' ')),
        codes: own.filter((token): token is Tokens.Code => token.type === 'code'),
        rows: own.flatMap((token) => (token.type === 'table' ? (token as Tokens.Table).rows.map((cells): [string, string] => [plain(marked.Parser.parseInline(cells[0]!.tokens)), cells.slice(1).map(({ tokens: cell }) => plain(marked.Parser.parseInline(cell))).join(' ').trim()]) : [])),
        also: own.flatMap((token) => (token.type === 'html' && token.raw.match(DIRECTIVE)?.[1] === 'also' ? token.raw.match(DIRECTIVE)![2]!.split(/\s*,\s*/) : [])),
        children: buildSections(inside, level + 1),
      };
    });
  }

  const { tokens, anchors } = takeAnchors(marked.lexer(markdown).filter(({ raw: source }) => !source.startsWith('<!-- Canonical:')));
  const [first, ...rest] = tokens.filter(({ type }, index) => index > 0 || type !== 'space');
  if (first?.type !== 'heading' || (first as Tokens.Heading).depth !== 1) throw new Error('The document has to start with its title');
  const [lead, table, ...more] = rest.slice(0, rest.findIndex(({ type }) => type === 'heading')).filter(({ type }) => type !== 'space');
  if (lead?.type !== 'paragraph' || table?.type !== 'table' || more.length) throw new Error('The document has to start with a paragraph and a table of tasks');
  return {
    title: (first as Tokens.Heading).text,
    lead: raw(marked.Parser.parseInline((lead as Tokens.Paragraph).tokens)),
    tasks: (table as Tokens.Table).rows.map(([want, target]) => {
      const link = target?.tokens[0] as Tokens.Link | undefined;
      if (link?.type !== 'link') throw new Error(`"${want?.text}" leads nowhere`);
      return { want: want?.text ?? '', target: link.href, name: link.text };
    }),
    parts: buildSections(rest, 2),
  };
}

/** All sections in the order of the document. */
export const flatten = (sections: Section[]): Section[] => sections.flatMap((section) => [section, ...flatten(section.children)]);

/** The document for agents and other readers of plain Markdown: without the marks for this site. */
export const cleanMarkdown = (markdown: string): string => markdown.replace(/^<!-- (?:\/?tabs|(?:widget|also):.*) -->\n\n?/gm, '');
