import hljs from 'highlight.js/lib/core';
import c from 'highlight.js/lib/languages/c';
import go from 'highlight.js/lib/languages/go';
import ini from 'highlight.js/lib/languages/ini';
import javascript from 'highlight.js/lib/languages/javascript';
import json from 'highlight.js/lib/languages/json';
import rust from 'highlight.js/lib/languages/rust';
import xml from 'highlight.js/lib/languages/xml';
import yaml from 'highlight.js/lib/languages/yaml';
import { escape, raw, type Html } from './html.ts';
import { markKeys, shell } from './shell.ts';

hljs.configure({ classPrefix: 't-' });
for (const [name, language] of Object.entries({ c, go, html: xml, ini, javascript, json, rust, yaml })) hljs.registerLanguage(name, language);

/** Turns code into markup. */
export function highlight(code: string, language: string): Html {
  if (language === 'bash' || language === 'powershell') return raw(shell(code));
  const markup = hljs.getLanguage(language) ? hljs.highlight(code, { language }).value : escape(code);
  // For INI files, the "on" in "online" counts as a value of its own.
  return raw(markKeys(language === 'ini' ? markup.replace(/<span class="t-literal">(\w+)<\/span>(?=[\w-])/g, '$1') : markup));
}
