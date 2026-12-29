import { iconPath, type IconName } from '../icons.ts';

/** An icon for markup that is made in the browser. */
export const iconMarkup = (name: IconName, className = ''): string => `<svg class="icon${className && ` ${className}`}" viewBox="0 0 24 24" aria-hidden="true">${iconPath(name)}</svg>`;
