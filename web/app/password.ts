/**
 * Says what is wrong with a new password. Whoever has a link can try passwords, as many as they want.
 *
 * The command line has the same rule in `password.rs`. The examples in `testdata/passwords.json` have to mean the same in
 * both.
 */

/** Too common to be the only words in a password. */
const WORDS = 'access account admin administrator america andrew android angel apple april arsenal ashley august autumn baby backup banana barcelona baseball basketball batman berlin black blue buster butterfly change changeme charlie cheese chelsea chocolate company computer cookie daniel database december default demo diamond dragon eagle example facebook family father february ferrari flower football freedom friday george germany ginger golden google green guest happy heaven hello hockey hunter iloveyou india instagram internet iphone january jennifer jessica jesus jordan july june killer letmein liverpool login london love lucky madrid manager march master matrix mercedes michael michelle microsoft monday money monkey motdepasse mother mustang my new ninja november october office orange paris parola pass passwd password passwort pepper phoenix pokemon porsche prince princess private purple robert root samsung saturday secret secure security senha september server shadow silver soccer spiderman spring star starwars summer sunday sunshine superman support system team temp test testing texas the thomas thursday tiger trustno tuesday user wednesday welcome whatever white william windows winter xipher yellow you your';

/** Letters that lie next to each other, on the keyboards of several countries or in the alphabet. */
const ROWS = 'abcdefghijklmnopqrstuvwxyz qwertyuiop asdfghjkl zxcvbnm qwertzuiop yxcvbnm azertyuiop qsdfghjklm wxcvbn 1q2w3e4r5t6y7u8i9o0p 1q2w3e4r5t6z7u8i9o0p qaz wsx edc rfv tgb yhn ujm';
/** Shorter parts of a row are also in ordinary words. */
const SHORTEST_ROW = 3;

/** Many people write a number or a sign in place of a letter. */
const STAND_INS: Record<string, string> = { a: '4@', b: '8', e: '3', g: '69', i: '1!|', l: '1!|', o: '0', s: '5$', t: '7+', z: '2' };

export type Problem = 'short' | 'few' | 'numbers' | 'common';

export function findProblem(password: string): Problem | undefined {
  const letters = Array.from(password);
  const has = (kind: RegExp): boolean => letters.some((letter) => kind.test(letter));
  const isMixed = has(/\p{Uppercase}/u) && has(/\p{Lowercase}/u) && has(/\p{N}/u) && has(/[^\p{Uppercase}\p{Lowercase}\p{N}]/u);
  if (letters.length < (isMixed ? 10 : 15)) return 'short';
  if (new Set(letters).size < 5) return 'few';
  if (!has(/\p{Alphabetic}/u)) return 'numbers';
  return isCommon(letters) ? 'common' : undefined;
}

/** Whether every letter belongs to a common word or to a row. */
function isCommon(letters: string[]): boolean {
  const words = WORDS.split(' ');
  const rows = ROWS.split(' ').flatMap((row) => [row, [...row].reverse().join('')]);
  const parts = rows.flatMap((row) => [...row].map((_, from) => row.slice(from)));
  const isKnown = letters.map(() => false);
  for (let start = 0; start < letters.length; start++) {
    const same = (known: string): number => {
      let count = 0;
      while (count < known.length && standsFor(letters[start + count], known[count]!)) count++;
      return count;
    };
    const longestWord = Math.max(0, ...words.filter((word) => same(word) === word.length).map((word) => word.length));
    const longestRow = Math.max(...parts.map(same));
    isKnown.fill(true, start, start + Math.max(longestWord, longestRow < SHORTEST_ROW ? 0 : longestRow));
  }
  return letters.every((letter, index) => isKnown[index] || !/\p{Alphabetic}/u.test(letter));
}

function standsFor(character: string | undefined, letter: string): boolean {
  if (!character) return false;
  return character.replace(/[A-Z]/, (capital) => capital.toLowerCase()) === letter || Boolean(STAND_INS[letter]?.includes(character));
}
