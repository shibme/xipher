import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { findProblem } from '../app/password.ts';

const read = (path: string): string => readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8');

test('a password means the same as on the command line', () => {
  const { good, bad } = JSON.parse(read('testdata/passwords.json')) as { good: string[]; bad: Record<string, string> };
  for (const password of good) assert.equal(findProblem(password), undefined, password);
  for (const [password, problem] of Object.entries(bad)) assert.equal(findProblem(password), problem, password);
});

test('the app knows the same words as the command line', () => {
  const [app, terminal] = [read('web/app/password.ts'), read('rust/crates/xipher-cli/src/password.rs')];
  for (const name of ['WORDS', 'ROWS']) {
    const list = (code: string): string | undefined => new RegExp(`const ${name}\\b[^=]*= ['"]([^'"]+)['"];`).exec(code)?.[1];
    assert.ok(list(app));
    assert.equal(list(app), list(terminal), name);
  }
});
