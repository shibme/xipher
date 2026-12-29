import { randomLetters } from '../src/client/scramble.ts';
import { morph } from './morph.ts';

const [ROWS, WIDTH] = [9, 15];
const WORDS = 'the only thing worse than a secret nobody keeps is one that everybody can read so keep yours where it is safe and give away nothing but the key'.split(' ');

/** Rows of words, none of them longer than the sheet is wide. */
function readable(): string[] {
  let next = (Math.random() * WORDS.length) | 0;
  return Array.from({ length: ROWS }, () => {
    let row = '';
    for (;;) {
      const word = WORDS[next % WORDS.length]!;
      if (row.length + word.length >= WIDTH) return row;
      row += `${row && ' '}${word}`;
      next++;
    }
  });
}

/** Draws the file that somebody has picked: a sheet with text that turns into ciphertext, or back. */
export function sheaf(host: HTMLElement, mode: 'encrypt' | 'decrypt'): (progress: number) => void {
  const [words, cipher] = [readable(), Array.from({ length: ROWS }, () => randomLetters(WIDTH))];
  host.className = `sheaf ${mode}`;
  const draw = mode === 'encrypt' ? morph(host, words, cipher) : morph(host, cipher, words);
  draw(0);
  return draw;
}
