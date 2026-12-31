import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { filesForXkms, target } from '../xkms.ts';

test('XKMS has the effects and the typeface of this website', async () => {
  for (const [name, content] of await filesForXkms()) {
    assert.ok(readFileSync(join(target, name)).equals(content), `${name} of XKMS is not up to date. Run: npm --prefix web run xkms`);
  }
});
