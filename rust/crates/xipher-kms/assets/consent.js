const KINDS = { user: 'Person', group: 'Group', service: 'Service' };
const remembered = memory('xkms_remember_identity');
const [form, rows, box, search] = [one('form'), one('.rows'), one('.switch input'), one('.search')];
const { token, state, provider, identities, header: [header, before] } = XKMS;

async function getKey({ kind, id }, remember) {
  if (remember) remembered.write(JSON.stringify({ provider, type: kind, id }));
  wait(['Getting the key for ', id]);
  const path = kind === 'group' ? `group/${encodeURIComponent(id)}` : kind;
  const answer = await fetch(`/api/v1/credential/${path}?${new URLSearchParams({ state })}`, { method: 'POST', headers: { [header]: before + token } }).catch(() => ({}));
  if (answer.ok) {
    const { redirect } = await answer.json();
    return wait(['Going back to ', 'Xipher'], { go: () => location.assign(redirect) });
  }
  show();
  // XKMS explains its answers in plain text, and a server in front of it uses HTML or nothing.
  const isFromXkms = answer.headers?.get('content-type')?.startsWith('text/plain');
  if (isFromXkms && [400, 401].includes(answer.status)) end('clock', 'This sign-in is over', 'Every sign-in works once, and for 15 minutes. Go back to Xipher and start again.');
  else if ([400, 413, 431].includes(answer.status)) end('warning', 'Your token is too long', 'You are signed in, but a server in front of XKMS doesn’t let your token through. An administrator can allow longer headers there.');
  else say(answer.status === 403 ? 'XKMS doesn’t give out a key for this identity.' : 'XKMS doesn’t answer. Try it again in a moment.');
}

/** There is nothing to choose, or not any more. */
function end(symbol, title, advice) {
  change(() => one('.step').replaceChildren(make('span', 'outcome', icon(symbol)), make('h1', '', title), make('p', '', advice)));
}

function offer() {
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

if (identities.length) offer();
else end('warning', 'Who are you?', 'You are signed in, but the identity provider doesn’t say as whom. An administrator can change which claims XKMS looks at.');
