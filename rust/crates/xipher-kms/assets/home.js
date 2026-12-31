const KINDS = { user: ['Person', 'alice@example.com'], group: ['Group', 'cloud-engineering'], service: ['Service', 'payment-service'] };
const form = one('form');
const [provider, name, kinds, link] = [one('select'), one('[name=name]'), one('.segments'), one('.link')];
const chosenProvider = () => XKMS.providers.find(({ id }) => id === provider.value);
const chosenKind = () => one('.segments :checked').value;

/** The address of a page in Xipher that gets something to do. */
function xipher(todo) {
  const address = new URL(XKMS.defaultXipherURL);
  for (const [key, value] of Object.entries(todo)) address.searchParams.set(key, value);
  address.hash = '';
  return address.href;
}

function showKind() {
  const kind = chosenKind();
  kinds.style.setProperty('--at', chosenProvider().types.indexOf(kind));
  name.placeholder = chosenProvider().placeholders?.[kind] ?? KINDS[kind][1];
}

/** Not every provider knows groups and services. */
function showProvider() {
  const { types } = chosenProvider();
  const before = one('.segments :checked')?.value;
  kinds.replaceChildren(
    ...types.map((kind) => {
      const input = make('input');
      Object.assign(input, { type: 'radio', name: 'kind', value: kind, checked: kind === (types.includes(before) ? before : types[0]) });
      return make('label', '', input, KINDS[kind][0]);
    }),
  );
  kinds.style.setProperty('--count', types.length);
  kinds.hidden = types.length < 2;
  showKind();
}

/** Asks for the public key first, so nobody gets a link that doesn't work. */
async function linkFor() {
  if (!form.reportValidity()) return;
  const path = [provider.value, chosenKind(), name.value.trim()].map(encodeURIComponent).join('/');
  const address = `${location.origin}${XKMS.pubKeyPath}${path}/.well-known/xipher`;
  const answer = await fetch(address, { headers: { accept: 'application/json' } }).catch(() => ({}));
  if (answer.ok) return xipher({ xk: address });
  say('XKMS doesn’t answer. Try it again in a moment.');
}

// Without a sign-in, XKMS only has keys for services, and those bring a token.
for (const part of document.querySelectorAll('[data-sign-in]')) part.hidden = !XKMS.providerURL;
one('[data-do=key]').onclick = () => wait(['Going to ', 'Xipher'], { go: () => location.assign(xipher({ provider: XKMS.providerURL })) });
form.onsubmit = async (event) => {
  event.preventDefault();
  const address = await linkFor();
  if (address) wait(['Going to ', 'Xipher'], { go: () => location.assign(address) });
};
one('[data-do=copy]').onclick = async () => {
  const address = await linkFor();
  if (!address) return;
  // Only pages with HTTPS may copy. Everybody else can still select the link.
  const isCopied = await navigator.clipboard?.writeText(address).then(() => true, () => false);
  link.textContent = address;
  say(isCopied ? 'Copied. Whoever opens this link can encrypt for them.' : 'This is the link:', false);
};
form.oninput = () => {
  link.textContent = '';
  say('');
};
name.oninput = () => name.setCustomValidity(name.value.trim() ? '' : 'Whose name is it?');
name.oninput();
provider.append(...XKMS.providers.map(({ id, name }) => new Option(name, id)));
provider.onchange = showProvider;
kinds.onchange = showKind;
one('[data-provider]').hidden = XKMS.providers.length < 2;
showProvider();
