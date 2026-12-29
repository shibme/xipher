import { html } from '../html.ts';
import { icon, logo } from '../icons.ts';
import type { Page } from '../layout.ts';
import { linksFrom } from '../site.ts';

/** The command line opens this page to ask for the key that lives in the browser. */
export function authPage(): Page {
  const link = linksFrom('web-auth/');
  return {
    path: 'web-auth/',
    name: 'auth',
    title: 'Your terminal asks for your key · Xipher',
    description: 'The Xipher command line opens this page to use the key from your browser.',
    isTask: true,
    scripts: ['core', 'auth'],
    // The command waits for the answer on the same computer.
    policy: { 'connect-src': "'self' http://127.0.0.1:* http://localhost:*" },
    body: html`<section class="task">
<canvas class="stream" data-stream="quiet" aria-hidden="true"></canvas>
<div class="task-card glass" data-auth="wait">
<div class="route" aria-hidden="true"><b>${logo('auth')}</b><i></i><b>${icon('terminal')}</b></div>
<div class="task-step" data-step="wait"><h1 tabindex="-1">One moment</h1><p>Xipher is looking at the request.</p></div>
<div class="task-step" data-step="ask"><h1 tabindex="-1"><a data-app target="_blank" rel="noopener"></a> asks for your key</h1><p>Look at your terminal. Approve this only if it shows the same code.</p><p class="session-code" data-code></p><p class="task-note" data-status role="status"></p><div class="panel-actions"><button type="button" class="button large" data-do="decline">Decline</button><button type="button" class="button primary large" data-do="approve">${icon('key')}<span>Approve</span></button></div></div>
<div class="task-step" data-step="done"><span class="outcome open">${icon('check')}</span><h1 tabindex="-1">Your terminal has the key</h1><p>You can close this tab.</p></div>
<div class="task-step" data-step="declined"><span class="outcome">${icon('close')}</span><h1 tabindex="-1">You declined</h1><p>Your terminal doesn’t get your key. You can close this tab.</p></div>
<div class="task-step" data-step="empty"><h1 tabindex="-1">There is no key in this browser</h1><p>Choose one in the app. Then run the command in your terminal again.</p><div class="panel-actions"><a class="button primary large" href="${link()}">Open the app${icon('arrow')}</a></div></div>
<div class="task-step" data-step="invalid"><h1 tabindex="-1">Only a terminal can open this page</h1><p>Run a command with <code class="keep">--web-auth</code>, and it leads you here with everything that this page needs.</p><div class="panel-actions"><a class="button large" href="${link('docs/#cli-webauth')}">How it works${icon('arrow')}</a></div></div>
</div>
</section>
<div class="toasts" role="status" aria-live="polite"></div>`,
  };
}
