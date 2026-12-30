const KINDS = { user: 'Person', group: 'Group', service: 'Service' };
const remembered = memory('xkms_remember_identity');
const [form, rows, box, search] = [one('form'), one('.rows'), one('.switch input'), one('.search')];
const TOO_LATE = ['clock', 'This sign-in is over', 'Every sign-in works once, and for 15 minutes. Go back to Xipher and start again.'];

// The token comes after the #, so it is in no log of a server. It must not stay in the address either.
const { token, state, provider } = Object.fromEntries(new URLSearchParams(location.hash.slice(1)));
history.replaceState(null, '', location.pathname);

/** Who somebody can be. XKMS checks the token itself when it is asked for a key. */
function readIdentities() {
  const payload = atob(token.split('.')[1].replaceAll('-', '+').replaceAll('_', '/'));
  const claims = JSON.parse(new TextDecoder().decode(Uint8Array.from(payload, (letter) => letter.charCodeAt(0))));
  const { user, service, group } = XKMS.claims[provider];
  // Some providers send one group as text, and only more of them as a list.
  const groups = [claims[group]].flat();
  return [['user', claims[user]], ['service', claims[service]], ...groups.map((name) => ['group', name])]
    .filter(([, id]) => id && typeof id === 'string')
    .map(([kind, id]) => ({ kind, id }));
}

async function getKey({ kind, id }, remember) {
  if (remember) remembered.write(JSON.stringify({ provider, type: kind, id }));
  wait(['Getting the key for ', id]);
  const path = kind === 'group' ? `group/${encodeURIComponent(id)}` : kind;
  const [header, before] = XKMS.header;
  const answer = await fetch(`/api/v1/credential/${path}?${new URLSearchParams({ state })}`, { method: 'POST', headers: { [header]: before + token } }).catch(() => ({}));
  if (answer.ok) {
    const { redirect } = await answer.json();
    return wait(['Going back to ', 'Xipher'], { go: () => location.assign(redirect) });
  }
  show();
  if ([400, 401].includes(answer.status)) end(...TOO_LATE);
  else say(answer.status === 403 ? 'XKMS doesn’t give out a key for this identity.' : 'XKMS doesn’t answer. Try it again in a moment.');
}

/** There is nothing to choose, or not any more. */
function end(symbol, title, advice) {
  change(() => one('.step').replaceChildren(make('span', 'outcome', icon(symbol)), make('h1', '', title), make('p', '', advice)));
}

function offer(identities) {
  const chosen = () => identities[form.elements.identity.value];
  rows.append(
    ...identities.map(({ kind, id }, index) => {
      const input = make('input');
      Object.assign(input, { type: 'radio', name: 'identity', value: index });
      return make('label', 'row', input, make('span', 'badge', icon(kind)), make('span', '', make('b', '', id), make('small', '', KINDS[kind])), icon('check'));
    }),
  );
  const nobody = make('p', 'hint', 'You don’t have an identity with this name.');
  nobody.hidden = true;
  rows.append(nobody);
  rows.classList.toggle('long', identities.length > 5);
  search.hidden = identities.length < 8;
  search.oninput = ({ target }) => {
    const wanted = target.value.trim().toLowerCase();
    const found = identities.map(({ id }) => id.toLowerCase().includes(wanted));
    for (const [index, isFound] of found.entries()) rows.children[index].hidden = !isFound;
    nobody.hidden = found.includes(true);
  };
  form.onchange = () => {
    one('form .primary').disabled = false;
  };
  form.onsubmit = (event) => {
    event.preventDefault();
    getKey(chosen(), box.checked);
  };
  one('[data-do=cancel]').onclick = () => wait(['Going back to ', 'Xipher'], { go: () => location.assign(`/cancel?${new URLSearchParams({ state })}`) });
  if (identities.length === 1 || identities[0].kind !== 'group') one('.row input').click();

  let last;
  try {
    const { provider: from, type, id } = JSON.parse(remembered.read());
    last = from === provider && identities.find((identity) => identity.kind === type && identity.id === id);
  } catch {}
  if (last) wait(['Getting the key for ', last.id], { seconds: 3, go: () => getKey(last, true), back: remembered.clear, backLabel: 'Choose another' });
  else if (remembered.read()) remembered.clear();
}

let identities = [];
try {
  identities = readIdentities();
} catch {}
if (!token || !state) end(...TOO_LATE);
else if (!identities.length) end('warning', 'Who are you?', 'You are signed in, but the identity provider doesn’t say as whom. An administrator can change which claims XKMS looks at.');
else offer(identities);
