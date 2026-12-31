"use strict";(()=>{var z=(t,r=document)=>[...r.querySelectorAll(t)],q=(t,r=document)=>{let e=r.querySelector(t);if(!e)throw new Error(`There is no ${t}`);return e},F=matchMedia("(prefers-reduced-motion: reduce)");function $(t,r){let{left:e,top:n,width:l,height:s}=r.getBoundingClientRect();document.dispatchEvent(new CustomEvent("xipher-wave",{detail:{x:e+l/2,y:n+s/2,kind:t}}))}function Y(t){let r=!1;return()=>{r||(r=!0,requestAnimationFrame(()=>{r=!1,t()}))}}var K=(t,r,e="0px")=>new IntersectionObserver(n=>r(n.at(-1)?.isIntersecting??!1),{rootMargin:e}).observe(t);var R=260;function V(){if(!matchMedia("(hover: hover)").matches)return;let t={x:0,y:0},r=Y(()=>{for(let e of z(".spot, .glass")){let{left:n,top:l,right:s,bottom:x}=e.getBoundingClientRect();t.x<n-R||t.x>s+R||t.y<l-R||t.y>x+R||(e.style.setProperty("--px",`${t.x-n}px`),e.style.setProperty("--py",`${t.y-l}px`))}});document.addEventListener("pointermove",({clientX:e,clientY:n})=>{Object.assign(t,{x:e,y:n}),r()},{passive:!0})}var I="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";var g=["the spare key is below the blue flower pot","DATABASE_URL=postgres://shop:hunter2@db/shop","wifi: moonlit-otter-42","Your test results are fine. Call me!","api_key: pay-4fQ2m9LkVx7T","We sign on Friday. Please tell nobody yet.","PIN for the front door: 4711","I said yes!","ssh deploy@10.4.2.17 -p 2222","account 5031 0007, 1200 euros by Monday","SESSION_KEY=b7e1f0c49ad25c3e","Grandma\u2019s recipe: twice as much butter","recovery code 9F3K-22QX-71LM","root password: correct horse battery staple","The surprise party starts at seven.","TOKEN=eyJhbGciOiJIUzI1NiJ9"],j=[...I,...Array.from({length:95},(t,r)=>String.fromCharCode(32+r)).filter(t=>!I.includes(t)),"\u2019"],[E,J]=[16,8],[M,S]=[48,78],[k,U]=[128,6],oe=`#version 300 es
in vec2 corner;
void main() { gl_Position = vec4(corner, 0., 1.); }`,re=`#version 300 es
precision highp float;
uniform vec2 size;
uniform float scale, time, power, cone;
uniform vec2 eye, reach;
uniform vec3 plain, light, deep, open, pointer;
uniform vec4 waves[3], words;
uniform sampler2D alphabet, messages;
out vec4 color;

const float ANGLE = 0.0537;
const float LETTER = ANGLE * ${(M/S).toFixed(4)};

float chance(vec2 seed) {
  vec3 p = fract(vec3(seed.xyx) * 0.1031);
  p += dot(p, p.yzx + 33.33);
  return fract((p.x + p.y) * p.z);
}

float letter(float code, vec2 inside, float height) {
  vec2 cell = vec2(mod(code, ${E}.), floor(code / ${E}.));
  return textureLod(alphabet, (cell + inside) / vec2(${E}., ${J}.), max(0., log2(${S}. / height))).r;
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
    ? floor(texelFetch(messages, ivec2(int(mod(column, ${k}.)), int(mod(ray * 5. + side * 3., ${g.length}.))), 0).r * 255. + 0.5)
    : floor(chance(vec2(column, ray * 3.)) * 32.);
  float shape = letter(code, inside, height);
  float beam = exp(-pow((inside.y - 0.5) * 3.4, 2.)) * flash * 0.11;
  float strength = clamp((shape * glow + beam) * seen * room * power, 0., 1.);
  color = vec4(ink * strength, strength);
}`,p=t=>[1,3,5].map(r=>parseInt(t.slice(r,r+2),16)/255),ne={light:{plain:p("#2f6d58"),light:p("#0086e0"),deep:p("#0b48e8"),open:p("#0b7a50"),power:.62},dark:{plain:p("#a9d8c6"),light:p("#3fe0ff"),deep:p("#3d7dff"),open:p("#7fdcb1"),power:.86}};function ie(){let t=document.createElement("canvas");t.width=E*M,t.height=J*S;let r=t.getContext("2d");return r.font='600 60px ui-monospace, "SF Mono", Menlo, "Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace',r.fillStyle="#fff",r.textAlign="center",j.forEach((e,n)=>r.fillText(e,(n%E+.5)*M,Math.floor(n/E)*S+59,M-6)),t}function ae(t){let r=[],e=k;for(let n=0;n<g.length;n++){let l=g[(t+n*7)%g.length];l.length+U>e||(r.push(l),e-=l.length+U)}return r.map((n,l)=>n+" ".repeat(U+Math.floor((e+l)/r.length))).join("")}function se(){let t=new Map(j.map((r,e)=>[r,e]));return Uint8Array.from(g.flatMap((r,e)=>Array.from(ae(e),n=>t.get(n)??t.get(" "))))}var ce=["[data-emblem], .route b, .outcome",".task-card"];function Q(t,r=ce){let e=t.getContext("webgl2",{antialias:!1,powerPreference:"low-power"});if(!e)return;let n=e.createProgram();for(let[o,a]of[[e.VERTEX_SHADER,oe],[e.FRAGMENT_SHADER,re]]){let c=e.createShader(o);e.shaderSource(c,a),e.compileShader(c),e.attachShader(n,c)}if(e.linkProgram(n),!e.getProgramParameter(n,e.LINK_STATUS)){console.warn("The letters behind the page can\u2019t be drawn:",e.getProgramInfoLog(n),...e.getAttachedShaders(n).map(o=>e.getShaderInfoLog(o)));return}e.useProgram(n),e.bindBuffer(e.ARRAY_BUFFER,e.createBuffer()),e.bufferData(e.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),e.STATIC_DRAW),e.enableVertexAttribArray(e.getAttribLocation(n,"corner")),e.vertexAttribPointer(e.getAttribLocation(n,"corner"),2,e.FLOAT,!1,0,0);let l=new Map,s=o=>(l.has(o)||l.set(o,e.getUniformLocation(n,o)),l.get(o));e.activeTexture(e.TEXTURE0),e.bindTexture(e.TEXTURE_2D,e.createTexture()),e.texImage2D(e.TEXTURE_2D,0,e.RGBA,e.RGBA,e.UNSIGNED_BYTE,ie()),e.generateMipmap(e.TEXTURE_2D),e.texParameteri(e.TEXTURE_2D,e.TEXTURE_MIN_FILTER,e.LINEAR_MIPMAP_LINEAR);for(let o of[e.TEXTURE_WRAP_S,e.TEXTURE_WRAP_T])e.texParameteri(e.TEXTURE_2D,o,e.CLAMP_TO_EDGE);e.activeTexture(e.TEXTURE1),e.bindTexture(e.TEXTURE_2D,e.createTexture()),e.pixelStorei(e.UNPACK_ALIGNMENT,1),e.texImage2D(e.TEXTURE_2D,0,e.R8,k,g.length,0,e.RED,e.UNSIGNED_BYTE,se());for(let o of[e.TEXTURE_MIN_FILTER,e.TEXTURE_MAG_FILTER])e.texParameteri(e.TEXTURE_2D,o,e.NEAREST);e.uniform1i(s("alphabet"),0),e.uniform1i(s("messages"),1);let x=document.documentElement,W=t.parentElement,Z=t.dataset.stream==="quiet",ee=r.flatMap(o=>[...W.querySelectorAll(o)]),m={x:NaN,y:NaN},D=W.querySelector("[data-words]"),i={x:0,y:0,toX:0,toY:0,power:0,isHere:!1},y=[],[G,_,v,N]=[40+Math.random()*600,0,0,0],[T,w]=[16,1];function C(){let{clientWidth:o,clientHeight:a}=t;if(!o||!a)return;let c=w*Math.min(devicePixelRatio,1.75,Math.sqrt(3e6/(o*a)));t.width=Math.round(o*c),t.height=Math.round(a*c),e.viewport(0,0,t.width,t.height),e.uniform2f(s("size"),t.width,t.height),e.uniform1f(s("scale"),c);let f=o<720;e.uniform1f(s("cone"),f?1.25:.96),e.uniform2f(s("reach"),f?46:Math.min(170,o*.12),f?190:Math.min(620,o*.42)),H()}function H(){let o=getComputedStyle(t).getPropertyValue("--dark").trim()==="1",{power:a,...c}=ne[o?"dark":"light"];for(let[f,d]of Object.entries(c))e.uniform3fv(s(f),d);e.uniform1f(s("power"),a*(Z?.6:1)),X(performance.now(),v?0:1)}function X(o,a=1){let{left:c,top:f}=t.getBoundingClientRect(),d=ee.map(h=>h.getBoundingClientRect()).find(({width:h})=>h),[u,b]=d?[d.left+d.width/2-c,d.top+d.height/2-f]:[t.clientWidth/2,t.clientHeight*.42];if(m.x=Number.isNaN(m.x)?u:m.x+(u-m.x)*a,m.y=Number.isNaN(m.y)?b:m.y+(b-m.y)*a,e.uniform2f(s("eye"),m.x,m.y),D){let{left:h,top:P,width:L,height:A}=D.getBoundingClientRect();e.uniform4f(s("words"),h+L/2-c,P+A/2-f,L/2,A/2)}e.uniform1f(s("time"),G),e.uniform3f(s("pointer"),i.x,i.y,i.power),y=y.filter(({start:h})=>o-h<1900);let O=new Float32Array(12);y.slice(-3).forEach(({x:h,y:P,kind:L,start:A},te)=>O.set([h,P,(o-A)*.78,L==="open"?2:1],te*4)),e.uniform4fv(s("waves"),O),e.drawArrays(e.TRIANGLES,0,3)}function B(o){v=requestAnimationFrame(B);let a=Math.min(60,o-_);a<10.5||(_=o,!document.querySelector("dialog[open]:not(.leaving)")&&(T+=(a-T)*.05,T>26&&w>.45&&([T,w]=[16,w*.8],C()),N*=.985,G+=a/1e3*(1+N*5),i.x+=(i.toX-i.x)*.14,i.y+=(i.toY-i.y)*.14,i.power+=((i.isHere?1:0)-i.power)*.06,X(o,.16)))}new ResizeObserver(C).observe(t),new MutationObserver(H).observe(x,{attributeFilter:["data-theme"]}),matchMedia("(prefers-color-scheme: dark)").addEventListener("change",H),C(),t.classList.add("ready"),t.addEventListener("webglcontextlost",()=>{cancelAnimationFrame(v),t.classList.remove("ready")}),!F.matches&&(addEventListener("pointermove",({clientX:o,clientY:a,pointerType:c})=>{let{left:f,top:d,bottom:u}=t.getBoundingClientRect(),b=i.isHere;i.isHere=c!=="touch"&&a<u,Object.assign(i,{toX:o-f,toY:a-d}),b||Object.assign(i,{x:i.toX,y:i.toY})},{passive:!0}),x.addEventListener("pointerleave",()=>i.isHere=!1),document.addEventListener("xipher-wave",o=>{let{x:a,y:c,kind:f}=o.detail,{left:d,top:u}=t.getBoundingClientRect();y.push({x:a-d,y:c-u,kind:f,start:performance.now()}),N=1}),K(t,o=>{cancelAnimationFrame(v),_=performance.now(),v=o?requestAnimationFrame(B):0}))}function le(){Q(q(".stream"),[".ring",".card"]),V(),document.addEventListener("click",({target:t})=>{let r=t.closest("a.row, .button.primary");r&&$("locked",r)},!0)}requestAnimationFrame(()=>setTimeout(le));})();
