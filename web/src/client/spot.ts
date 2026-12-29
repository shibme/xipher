import { all, eachFrame } from './dom.ts';

const REACH = 260;

/** A light that follows the pointer along the edges of cards, also of those that come later. */
export function followPointer(): void {
  if (!matchMedia('(hover: hover)').matches) return;
  const pointer = { x: 0, y: 0 };
  const shine = eachFrame(() => {
    for (const spot of all('.spot, .glass')) {
      const { left, top, right, bottom } = spot.getBoundingClientRect();
      if (pointer.x < left - REACH || pointer.x > right + REACH || pointer.y < top - REACH || pointer.y > bottom + REACH) continue;
      spot.style.setProperty('--px', `${pointer.x - left}px`);
      spot.style.setProperty('--py', `${pointer.y - top}px`);
    }
  });
  document.addEventListener(
    'pointermove',
    ({ clientX, clientY }) => {
      Object.assign(pointer, { x: clientX, y: clientY });
      shine();
    },
    { passive: true },
  );
}
