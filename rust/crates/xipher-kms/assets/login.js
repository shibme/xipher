const remembered = memory('xkms_remember_provider');
const box = one('.switch input');
const address = (name) => `/login?${XKMS.params}&provider=${encodeURIComponent(name)}`;

function signIn(name, { remember, ...options } = {}) {
  const go = () => {
    if (remember) remembered.write(name);
    location.assign(address(name));
  };
  wait(['Going to ', name], { seconds: XKMS.redirectDelay, go, ...options });
}

one('.rows').append(
  ...XKMS.providers.map((name) => {
    const row = make('a', 'row', make('span', 'badge', [...name][0]), make('span', '', make('b', '', name)), icon('arrow'));
    row.href = address(name);
    row.onclick = (event) => {
      // Another tab is still possible.
      if (event.ctrlKey || event.metaKey || event.shiftKey) return;
      event.preventDefault();
      signIn(name, { remember: XKMS.remember && box.checked });
    };
    return row;
  }),
);
one('.switch').hidden = !XKMS.remember;
one('[data-do=cancel]').onclick = () => wait(['Going back to ', 'Xipher'], { go: () => location.assign(`/login?${XKMS.params}&cancel=1`) });

const last = XKMS.remember ? remembered.read() : '';
if (XKMS.providers.includes(last)) signIn(last, { remember: true, back: remembered.clear, backLabel: 'Choose another' });
else if (last) remembered.clear();
