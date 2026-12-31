import { calm, watchView, type WaveKind } from './dom.ts';
import { LETTERS } from './scramble.ts';

/**
 * Text comes in from the left, passes through the logo, and leaves as ciphertext on the right. The letters lie on rays
 * that meet behind the logo, so they get smaller on their way there and larger afterwards.
 */

/** What comes in. None of it is real. */
const MESSAGES = [
  'the spare key is below the blue flower pot',
  'DATABASE_URL=postgres://shop:hunter2@db/shop',
  'wifi: moonlit-otter-42',
  'Your test results are fine. Call me!',
  'api_key: pay-4fQ2m9LkVx7T',
  'We sign on Friday. Please tell nobody yet.',
  'PIN for the front door: 4711',
  'I said yes!',
  'ssh deploy@10.4.2.17 -p 2222',
  'account 5031 0007, 1200 euros by Monday',
  'SESSION_KEY=b7e1f0c49ad25c3e',
  'Grandma’s recipe: twice as much butter',
  'recovery code 9F3K-22QX-71LM',
  'root password: correct horse battery staple',
  'The surprise party starts at seven.',
  'TOKEN=eyJhbGciOiJIUzI1NiJ9',
];

/** The letters of ciphertext come first, so that the picture can pick them without looking anything up. */
const ALPHABET = [...LETTERS, ...Array.from({ length: 95 }, (_, index) => String.fromCharCode(32 + index)).filter((letter) => !LETTERS.includes(letter)), '’'];
const [ACROSS, DOWN] = [16, 8];
const [CELL_WIDTH, CELL_HEIGHT] = [48, 78];
/** The letters in a row, and at least so many spaces after each message */
const [LENGTH, GAP] = [128, 6];

const VERTEX = `#version 300 es
in vec2 corner;
void main() { gl_Position = vec4(corner, 0., 1.); }`;

const FRAGMENT = `#version 300 es
precision highp float;
uniform vec2 size;
uniform float scale, time, power, cone;
uniform vec2 eye, reach;
uniform vec3 plain, light, deep, open, pointer;
uniform vec4 waves[3], words;
uniform sampler2D alphabet, messages;
out vec4 color;

const float ANGLE = 0.0537;
const float LETTER = ANGLE * ${(CELL_WIDTH / CELL_HEIGHT).toFixed(4)};

float chance(vec2 seed) {
  vec3 p = fract(vec3(seed.xyx) * 0.1031);
  p += dot(p, p.yzx + 33.33);
  return fract((p.x + p.y) * p.z);
}

float letter(float code, vec2 inside, float height) {
  vec2 cell = vec2(mod(code, ${ACROSS}.), floor(code / ${ACROSS}.));
  return textureLod(alphabet, (cell + inside) / vec2(${ACROSS}., ${DOWN}.), max(0., log2(${CELL_HEIGHT}. / height))).r;
}

void main() {
  vec2 at = vec2(gl_FragCoord.x, size.y - gl_FragCoord.y) / scale;
  vec2 from = at - eye;
  float side = from.x < 0. ? -1. : 1.;
  float distance = max(length(from), 1.);
  float angle = atan(from.y, abs(from.x));
  float ray = floor(angle / ANGLE);
  float luck = chance(vec2(ray + 40., 7.));

  float way = log(distance / 24.) / LETTER;
  float line = side * way - time * mix(1.7, 3.4, luck);
  float column = floor(line);
  vec2 inside = vec2(line - column, angle / ANGLE - ray);
  float height = distance * ANGLE * scale;

  // A flash of light runs along each ray, through the logo and on.
  float end = log(length(size / scale) * 0.62 / 24.) / LETTER;
  float place = side * way / end;
  float head = fract(time * mix(0.035, 0.06, chance(vec2(ray, 3.))) + luck) * 2.9 - 1.45;
  float behind = head - place;
  float flash = behind > 0. ? exp(-behind * 6.) : exp(behind * 70.);

  float seen = smoothstep(cone, cone * 0.42, abs(angle)) * smoothstep(reach.x, reach.y, distance);
  float glow = 0.2 + 0.8 * flash;
  float turned = 0.;
  vec3 ink = side < 0. ? plain : mix(light, deep, smoothstep(0.35, 1., place));

  // The letters give way to what there is to read in front of them.
  vec2 beside = max(abs(at - words.xy) - words.zw, 0.);
  float room = words.z > 0. ? mix(0.1, 1., smoothstep(0., 130., length(beside * vec2(1., 1.5)))) : 1.;

  float close = pointer.z * exp(-dot(at - pointer.xy, at - pointer.xy) / 26000.);
  glow += close * 0.75;
  for (int index = 0; index < 3; index++) {
    vec4 wave = waves[index];
    if (wave.w == 0.) continue;
    float ring = (length(at - wave.xy) - wave.z) / (70. + wave.z * 0.16);
    float hit = exp(-ring * ring * 4.) * clamp(1.25 - wave.z / 1300., 0., 1.);
    glow += hit * 1.5;
    seen = max(seen, hit * 0.75 * smoothstep(reach.x * 0.6, reach.y * 0.8, distance));
    ink = mix(ink, wave.w > 1.5 ? open : light, hit);
    if (hit > 0.3) turned = wave.w;
  }

  bool readable = turned == 0. ? side < 0. : turned > 1.5;
  float code = readable
    ? floor(texelFetch(messages, ivec2(int(mod(column, ${LENGTH}.)), int(mod(ray * 5. + side * 3., ${MESSAGES.length}.))), 0).r * 255. + 0.5)
    : floor(chance(vec2(column, ray * 3.)) * 32.);
  float shape = letter(code, inside, height);
  float beam = exp(-pow((inside.y - 0.5) * 3.4, 2.)) * flash * 0.11;
  float strength = clamp((shape * glow + beam) * seen * room * power, 0., 1.);
  color = vec4(ink * strength, strength);
}`;

interface Wave {
  x: number;
  y: number;
  kind: WaveKind;
  start: number;
}

type Color = [number, number, number];
const color = (hex: string): Color => [1, 3, 5].map((start) => parseInt(hex.slice(start, start + 2), 16) / 255) as Color;
const COLORS = {
  light: { plain: color('#2f6d58'), light: color('#0086e0'), deep: color('#0b48e8'), open: color('#0b7a50'), power: 0.62 },
  dark: { plain: color('#a9d8c6'), light: color('#3fe0ff'), deep: color('#3d7dff'), open: color('#7fdcb1'), power: 0.86 },
};

function drawAlphabet(): HTMLCanvasElement {
  const canvas = document.createElement('canvas');
  canvas.width = ACROSS * CELL_WIDTH;
  canvas.height = DOWN * CELL_HEIGHT;
  const context = canvas.getContext('2d')!;
  context.font = '600 60px ui-monospace, "SF Mono", Menlo, "Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace';
  context.fillStyle = '#fff';
  context.textAlign = 'center';
  ALPHABET.forEach((letter, index) => context.fillText(letter, ((index % ACROSS) + 0.5) * CELL_WIDTH, Math.floor(index / ACROSS) * CELL_HEIGHT + 59, CELL_WIDTH - 6));
  return canvas;
}

/** Every row begins with another message, and then come as many as fit. After its end it starts over, so nothing may be cut off there. */
function writeRow(first: number): string {
  const parts: string[] = [];
  let room = LENGTH;
  for (let step = 0; step < MESSAGES.length; step++) {
    const next = MESSAGES[(first + step * 7) % MESSAGES.length]!;
    if (next.length + GAP > room) continue;
    parts.push(next);
    room -= next.length + GAP;
  }
  return parts.map((part, index) => part + ' '.repeat(GAP + Math.floor((room + index) / parts.length))).join('');
}

function writeMessages(): Uint8Array {
  const codes = new Map(ALPHABET.map((letter, index) => [letter, index]));
  return Uint8Array.from(MESSAGES.flatMap((_, index) => Array.from(writeRow(index), (letter) => codes.get(letter) ?? codes.get(' ')!)));
}

/** The rays meet at the first of these that can be seen. */
const EYES = ['[data-emblem], .route b, .outcome', '.task-card'];

export function stream(canvas: HTMLCanvasElement, meetAt = EYES): void {
  const gl = canvas.getContext('webgl2', { antialias: false, powerPreference: 'low-power' });
  // Without it, the page has its colors, and that is enough.
  if (!gl) return;

  const program = gl.createProgram();
  for (const [kind, source] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]] as const) {
    const shader = gl.createShader(kind)!;
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    gl.attachShader(program, shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    console.warn('The letters behind the page can’t be drawn:', gl.getProgramInfoLog(program), ...gl.getAttachedShaders(program)!.map((shader) => gl.getShaderInfoLog(shader)));
    return;
  }
  gl.useProgram(program);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(gl.getAttribLocation(program, 'corner'));
  gl.vertexAttribPointer(gl.getAttribLocation(program, 'corner'), 2, gl.FLOAT, false, 0, 0);

  const places = new Map<string, WebGLUniformLocation | null>();
  const place = (name: string): WebGLUniformLocation | null => {
    if (!places.has(name)) places.set(name, gl.getUniformLocation(program, name));
    return places.get(name)!;
  };

  gl.activeTexture(gl.TEXTURE0);
  gl.bindTexture(gl.TEXTURE_2D, gl.createTexture());
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, drawAlphabet());
  gl.generateMipmap(gl.TEXTURE_2D);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
  for (const edge of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D, edge, gl.CLAMP_TO_EDGE);
  gl.activeTexture(gl.TEXTURE1);
  gl.bindTexture(gl.TEXTURE_2D, gl.createTexture());
  gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, LENGTH, MESSAGES.length, 0, gl.RED, gl.UNSIGNED_BYTE, writeMessages());
  for (const filter of [gl.TEXTURE_MIN_FILTER, gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D, filter, gl.NEAREST);
  gl.uniform1i(place('alphabet'), 0);
  gl.uniform1i(place('messages'), 1);

  const root = document.documentElement;
  const section = canvas.parentElement!;
  const isQuiet = canvas.dataset.stream === 'quiet';
  const eyes = meetAt.flatMap((selector) => [...section.querySelectorAll(selector)]);
  const eye = { x: NaN, y: NaN };
  const words = section.querySelector('[data-words]');
  const pointer = { x: 0, y: 0, toX: 0, toY: 0, power: 0, isHere: false };
  let waves: Wave[] = [];
  let [clock, before, frame, rush] = [40 + Math.random() * 600, 0, 0, 0];
  /** Milliseconds between two pictures. If a computer can't keep up, the pictures get fewer points. */
  let [pace, quality] = [16, 1];

  function resize(): void {
    const { clientWidth, clientHeight } = canvas;
    if (!clientWidth || !clientHeight) return;
    // Sharp enough, and never more than about three million points.
    const scale = quality * Math.min(devicePixelRatio, 1.75, Math.sqrt(3_000_000 / (clientWidth * clientHeight)));
    canvas.width = Math.round(clientWidth * scale);
    canvas.height = Math.round(clientHeight * scale);
    gl!.viewport(0, 0, canvas.width, canvas.height);
    gl!.uniform2f(place('size'), canvas.width, canvas.height);
    gl!.uniform1f(place('scale'), scale);
    const isNarrow = clientWidth < 720;
    gl!.uniform1f(place('cone'), isNarrow ? 1.25 : 0.96);
    gl!.uniform2f(place('reach'), isNarrow ? 46 : Math.min(170, clientWidth * 0.12), isNarrow ? 190 : Math.min(620, clientWidth * 0.42));
    look();
  }

  /** Takes on the colors of the page. It draws at once, because a new size empties the picture, and nobody should see that. */
  function look(): void {
    const isDark = getComputedStyle(canvas).getPropertyValue('--dark').trim() === '1';
    const { power, ...colors } = COLORS[isDark ? 'dark' : 'light'];
    for (const [name, value] of Object.entries(colors)) gl!.uniform3fv(place(name), value);
    gl!.uniform1f(place('power'), power * (isQuiet ? 0.6 : 1));
    draw(performance.now(), frame ? 0 : 1);
  }

  function draw(now: number, pull = 1): void {
    const { left, top } = canvas.getBoundingClientRect();
    const box = eyes.map((element) => element.getBoundingClientRect()).find(({ width }) => width);
    const [x, y] = box ? [box.left + box.width / 2 - left, box.top + box.height / 2 - top] : [canvas.clientWidth / 2, canvas.clientHeight * 0.42];
    // It glides there. The first time, it is simply there.
    eye.x = Number.isNaN(eye.x) ? x : eye.x + (x - eye.x) * pull;
    eye.y = Number.isNaN(eye.y) ? y : eye.y + (y - eye.y) * pull;
    gl!.uniform2f(place('eye'), eye.x, eye.y);
    if (words) {
      const { left: start, top: above, width, height } = words.getBoundingClientRect();
      gl!.uniform4f(place('words'), start + width / 2 - left, above + height / 2 - top, width / 2, height / 2);
    }
    gl!.uniform1f(place('time'), clock);
    gl!.uniform3f(place('pointer'), pointer.x, pointer.y, pointer.power);
    waves = waves.filter(({ start }) => now - start < 1900);
    const values = new Float32Array(12);
    waves.slice(-3).forEach(({ x, y, kind, start }, index) => values.set([x, y, (now - start) * 0.78, kind === 'open' ? 2 : 1], index * 4));
    gl!.uniform4fv(place('waves'), values);
    gl!.drawArrays(gl!.TRIANGLES, 0, 3);
  }

  function tick(now: number): void {
    frame = requestAnimationFrame(tick);
    const passed = Math.min(60, now - before);
    // The screen may be faster than anybody needs here.
    if (passed < 10.5) return;
    before = now;
    // Behind a dialog, everything is blurred. Nobody misses anything if it rests.
    if (document.querySelector('dialog[open]:not(.leaving)')) return;
    pace += (passed - pace) * 0.05;
    if (pace > 26 && quality > 0.45) {
      [pace, quality] = [16, quality * 0.8];
      resize();
    }
    rush *= 0.985;
    clock += (passed / 1000) * (1 + rush * 5);
    pointer.x += (pointer.toX - pointer.x) * 0.14;
    pointer.y += (pointer.toY - pointer.y) * 0.14;
    pointer.power += ((pointer.isHere ? 1 : 0) - pointer.power) * 0.06;
    draw(now, 0.16);
  }

  new ResizeObserver(resize).observe(canvas);
  new MutationObserver(look).observe(root, { attributeFilter: ['data-theme'] });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', look);
  resize();
  canvas.classList.add('ready');
  canvas.addEventListener('webglcontextlost', () => {
    cancelAnimationFrame(frame);
    canvas.classList.remove('ready');
  });
  if (calm.matches) return;

  addEventListener(
    'pointermove',
    ({ clientX, clientY, pointerType }) => {
      const { left, top, bottom } = canvas.getBoundingClientRect();
      const wasHere = pointer.isHere;
      pointer.isHere = pointerType !== 'touch' && clientY < bottom;
      Object.assign(pointer, { toX: clientX - left, toY: clientY - top });
      if (!wasHere) Object.assign(pointer, { x: pointer.toX, y: pointer.toY });
    },
    { passive: true },
  );
  root.addEventListener('pointerleave', () => (pointer.isHere = false));
  document.addEventListener('xipher-wave', (event) => {
    const { x, y, kind } = (event as CustomEvent<Omit<Wave, 'start'>>).detail;
    const { left, top } = canvas.getBoundingClientRect();
    waves.push({ x: x - left, y: y - top, kind, start: performance.now() });
    rush = 1;
  });
  watchView(canvas, (isVisible) => {
    cancelAnimationFrame(frame);
    before = performance.now();
    frame = isVisible ? requestAnimationFrame(tick) : 0;
  });
}
