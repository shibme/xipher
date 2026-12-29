import { html } from '../html.ts';
import { icon, logo } from '../icons.ts';
import type { Page } from '../layout.ts';

/** Gets a public key from another website. The app itself may not connect to anything but its own address. */
export const resolvePage = (): Page => ({
  path: 'resolve/',
  name: 'resolve',
  title: 'Getting a public key · Xipher',
  description: 'Gets a public key from the address in a link.',
  isTask: true,
  scripts: ['resolve'],
  policy: { 'connect-src': "'self' https: http://localhost:* http://127.0.0.1:*" },
  body: html`<section class="task">
<canvas class="stream" data-stream="quiet" aria-hidden="true"></canvas>
<div class="task-card glass">
<div class="route back" aria-hidden="true"><b>${logo('resolve')}</b><i></i><b>${icon('globe')}</b></div>
<div class="task-step"><h1 data-title>Getting the public key</h1><p data-status role="status">It takes only a moment.</p></div>
</div>
</section>`,
});
