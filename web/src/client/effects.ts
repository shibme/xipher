/* What moves on the pages of XKMS. `npm run xkms` puts it there, so that both look alike. A sign-in never needs any of this. */
import { one, wave } from './dom.ts';
import { followPointer } from './spot.ts';
import { stream } from './stream.ts';

function start(): void {
  // While somebody waits, the letters go through the logo in the ring.
  stream(one<HTMLCanvasElement>('.stream'), ['.ring', '.card']);
  followPointer();
  // This comes before the page itself, because what was pressed may be gone afterwards.
  document.addEventListener(
    'click',
    ({ target }) => {
      const pressed = (target as Element).closest('a.row, .button.primary');
      if (pressed) wave('locked', pressed);
    },
    true,
  );
}

// People see the page first. Somebody who only passes through never starts it.
requestAnimationFrame(() => setTimeout(start));
