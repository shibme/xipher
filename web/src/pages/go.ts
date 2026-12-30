import { html } from '../html.ts';
import { icon, logo } from '../icons.ts';
import { linksFrom, site } from '../site.ts';

/**
 * The address of the Go package. The `go` command only reads the first lines, and it wants them as simple as possible.
 * Browsers go on to the source code.
 */
export function goPage(styles: string): string {
  const link = linksFrom('xipher/');
  return html`<!doctype html>
<html lang="en" data-page="go">
<head>
<meta charset="utf-8">
<meta name="go-import" content="xipher.org/xipher git ${site.github}">
<meta name="go-source" content="xipher.org/xipher ${site.github} ${site.github}/tree/main{/dir} ${site.github}/blob/main{/dir}/{file}#L{line}">
<meta http-equiv="refresh" content="1; url=${site.github}">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Xipher for Go</title>
<link rel="icon" href="${link('assets/images/logo.svg')}" type="image/svg+xml">
<link rel="stylesheet" href="${link(styles)}">
</head>
<body>
<main class="task"><div class="task-card glass">
<div class="route" aria-hidden="true"><b>${logo('go')}</b><i></i><b>${icon('code')}</b></div>
<div class="task-step"><h1>Xipher for Go</h1><p>One moment, the source code is on GitHub. The reference is on pkg.go.dev.</p><div class="panel-actions"><a class="button large" href="https://pkg.go.dev/xipher.org/xipher">${icon('book')}Reference</a><a class="button primary large" href="${site.github}">${icon('code')}Source code</a></div></div>
</div></main>
</body>
</html>
`.value;
}
