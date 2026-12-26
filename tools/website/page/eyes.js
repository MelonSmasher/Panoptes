// Every device of the demo is an eye. They open as the network is swept, look at the pointer, and answer each question of the page by where
// they go. How far somebody has scrolled is the only thing that moves them. Without this, the page shows pictures of the product instead.
import { devices, said, today } from "./network.js";

const RED = "#e4000f";
const story = document.querySelector(".story");
const canvas = story.querySelector("canvas");
const c = canvas.getContext("2d");
const scenes = [...story.querySelectorAll(".scene")];
const names = story.querySelector(".names");
const tag = story.querySelector(".tag");
const typed = story.querySelector(".ask__typed");
const still = matchMedia("(prefers-reduced-motion: reduce)");

const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
const mix = (a, b, t) => a + (b - a) * t;
const ease = (t) => (t < 0.5 ? 4 * t ** 3 : 1 - (-2 * t + 2) ** 3 / 2);
/** Always the same numbers, so that the crowd looks alike at each visit. */
const halton = (i, base) => {
  let f = 1;
  let r = 0;
  for (; i > 0; i = Math.floor(i / base)) r += (f /= base) * (i % base);
  return r;
};

const eyes = devices.map(([id, name, ip, shows, rdp, sw, port, behind], i) => ({
  id, name, ip, shows, rdp: !!rdp, sw, port, behind: !!behind, i,
  size: 1 + 0.92 * Math.sqrt(shows),
  gx: 0, gy: 0, blink: 0, opened: 0, places: [],
}));
const tank = eyes.find((e) => e.id === "02");
const lobby = eyes.find((e) => e.id === "37");
const cutOff = eyes.filter((e) => e.sw === 1);

/** What each scene stands on, what its eyes are made of, and the color of one that's closed. */
const light = { white: "#fff", iris: RED, pupil: "#000" };
const dark = { white: "#000", iris: RED, pupil: "#000" };
const grounds = [
  { ground: RED, of: light, line: "#000" },
  { ground: "#fff", of: dark, line: "#bdbdbd" },
  { ground: "#000", of: light, line: "#5e5e5e" },
  { ground: "#000", of: light, line: "#5e5e5e" },
  { ground: "#000", of: light, line: "#5e5e5e" },
  { ground: RED, of: light, line: "#000" },
];

let W = 0;
let H = 0;
let small = false;
let edge = 0;
let plan = {}; // where the switches, the cable and the hours are

/** Where an element of a scene is on the stage while that scene stands still. */
function rect(scene, what) {
  const all = [...scenes[scene].querySelectorAll(what)].map((e) => e.getBoundingClientRect());
  const from = canvas.getBoundingClientRect().top;
  if (!all.length) return { x: 0, y: 0, r: 0, b: 0 };
  return { x: Math.min(...all.map((a) => a.left)), y: Math.min(...all.map((a) => a.top)) - from, r: Math.max(...all.map((a) => a.right)), b: Math.max(...all.map((a) => a.bottom)) - from };
}

/** A crowd that keeps clear of the words. The more a device shows, the larger its eye. The largest find their place first. */
function crowd() {
  const top = canvas.getBoundingClientRect().top;
  const words = [...scenes[0].querySelectorAll("h1, .scene__what, .scene__do")].flatMap((e) => {
    const range = document.createRange();
    range.selectNodeContents(e);
    return [...range.getClientRects()].filter((l) => l.width > 1).map((l) => ({ x: l.left, y: l.top - top, r: l.right, b: l.bottom - top }));
  });
  const free = W * H - words.reduce((sum, w) => sum + (w.r - w.x) * (w.b - w.y), 0);
  const order = eyes.toSorted((a, b) => b.size - a.size || a.i - b.i);
  const gap = small ? 3 : 7;
  const all = eyes.reduce((sum, e) => sum + e.size ** 2, 0);
  let unit = Math.sqrt((free * 0.7) / (Math.PI * all));
  for (;;) {
    const placed = [];
    for (const [n, e] of order.entries()) {
      const r = unit * e.size;
      let best;
      for (let k = 1; k <= 520; k++) {
        const x = mix(-0.02, 1.03, halton(k + n * 41, 2)) * W;
        const y = mix(0, 1.05, halton(k + n * 41, 3)) * H;
        // Over the edge by a third at most, and never at the top.
        if (x < r * 0.62 || y < r + 6 || x > W - r * 0.4 || y > H - r * 0.4) continue;
        let room = Infinity;
        for (const w of words) room = Math.min(room, Math.hypot(x - clamp(x, w.x, w.r), y - clamp(y, w.y, w.b)) - (small ? 8 : 18));
        for (const o of placed) room = Math.min(room, Math.hypot(x - o.x, y - o.y) - o.r - gap);
        // As close to the others as it gets, so that there's room for the next one.
        if (room >= r && (!best || room < best.room)) best = { x, y, r, room };
      }
      if (!best) break;
      placed.push(best);
    }
    if (placed.length === eyes.length || unit < 4) {
      order.forEach((e, n) => (e.places[0] = { ...(placed[n] ?? { x: W / 2, y: H + 80, r: 8 }), open: 1 }));
      return;
    }
    unit *= 0.965;
  }
}

/** The ones with the port in a row, the others closed in a line below. */
function answer() {
  const top = rect(1, "h2, .ask").b;
  const found = eyes.filter((e) => e.rdp);
  const others = eyes.filter((e) => !e.rdp);
  const columns = small ? 3 : W < H ? 5 : 9;
  const width = (W - 2 * edge) / columns;
  const rows = Math.ceil(found.length / columns);
  const room = H - top - (small ? 60 : 110);
  const r = Math.min(width * (small ? 0.34 : 0.45), (room / rows - (small ? 44 : 64)) / 2);
  const high = 2 * r + (small ? 46 : 64);
  const from = top + (room - high * rows) / 2 + r + (small ? 14 : 20);
  found.forEach((e, i) => (e.places[1] = { x: edge + width * ((i % columns) + (small ? 0.5 : 0)) + (small ? 0 : r), y: from + high * Math.floor(i / columns), r, open: 1, name: true }));
  others.forEach((e, i) => (e.places[1] = { x: edge + ((W - 2 * edge) * (i + 0.5)) / others.length, y: H - (small ? 26 : 44), r: Math.min(((W - 2 * edge) / others.length) * 0.36, 14), open: 0 }));
}

/** Both switches with their ports, everybody in the one that they're plugged into, and the guests below their access point. */
function plugged(scene) {
  const top = rect(2, "h2").b;
  const rows = small ? 4 : 2;
  const columns = 48 / rows;
  const wide = W - 2 * edge;
  const p = Math.min(wide / (columns + (small ? 0.6 : 2.1)), ((H - top) * 0.62) / (small ? 9 : 6.4));
  const pad = p * 0.3;
  const office = { x: edge, y: top + (H - top) * (small ? 0.05 : 0.09), p, columns, rows, ports: 48, name: "sw-office" };
  office.w = columns * p + (small ? p * 0.6 : p * 2.1);
  office.h = rows * p + 2 * pad;
  const two = small ? 12 : 12;
  const house = { p, columns: two, rows: 2, ports: 24, name: "sw-warehouse" };
  house.w = two * p + (small ? p * 0.6 : p * 2.1);
  house.h = 2 * p + 2 * pad;
  house.x = small ? office.x : office.x + office.w - house.w;
  const floor = small ? Math.min(rect(2, ".scene__do").y, rect(3, ".scene__what").y) - 14 : H;
  house.y = Math.min(floor - house.h - (small ? 26 : p * 1.5), office.y + office.h + (H - office.y - office.h) * (small ? 0.62 : 0.5));
  for (const s of [office, house]) {
    s.at = (n) => {
      const column = s.rows === 2 ? Math.floor((n - 1) / 2) : (n - 1) % s.columns;
      const row = s.rows === 2 ? (n - 1) % 2 : Math.floor((n - 1) / s.columns);
      return { x: s.x + pad + (column + 0.5) * p, y: s.y + pad + (row + 0.5) * p };
    };
  }
  const from = small ? { x: office.x + office.w - p * 0.8, y: office.y + office.h + p * 0.25 } : { x: office.x + office.w - p * 0.75, y: office.y + office.h - pad - p * 0.5 };
  const to = { x: house.x + house.w - p * 0.8, y: small ? house.y - p * 0.25 : house.y + pad + p * 0.5 };
  plan = { ...plan, office, house, from, to, p };
  const guests = eyes.filter((e) => e.behind);
  const ap = office.at(24);
  const gr = p * 0.36;
  const gy = office.y + office.h + p * (small ? 0.75 : 1.1);
  const step = p * (small ? 0.86 : 0.92);
  const per = small ? 6 : guests.length;
  const across = step * (Math.min(per, guests.length) - 1);
  const gx = clamp(ap.x - across / 2, edge + gr, W - edge - p * 1.9 - across - gr);
  plan.guests = { x: gx, y: gy, w: across, ap };
  for (const e of eyes) {
    const cut = scene === 3 && e.sw === 1;
    let place = { x: W * 0.5, y: H + 60, r: p * 0.3, open: 0 };
    if (e.behind) {
      const i = guests.indexOf(e);
      place = { x: gx + step * (i % per), y: gy + step * Math.floor(i / per), r: gr, open: 1 };
    } else if (e.port) place = { ...(e.sw ? house : office).at(e.port), r: p * 0.4, open: cut ? 0 : 1 };
    e.places[scene] = place;
  }
}

/** One eye as large as the stage, and what it said around its pupil. */
function close() {
  const r = small ? W * 0.56 : Math.min(H * 0.6, W * 0.35);
  const at = small ? { x: W * 0.66, y: H - r * 0.5 } : { x: W - r * 0.7, y: H * 0.5 };
  for (const e of eyes) e.places[4] = e === tank ? { ...at, r, open: 1 } : { ...e.places[3], x: e.places[3].x + (e.places[3].x - at.x) * 0.6, y: e.places[3].y + (H + 200), r: e.places[3].r, open: 0 };
  plan.iris = { ...at, r };
}

/** Today by the hour. Whoever something happened to is there once for each time. */
function day() {
  const top = rect(5, "h2, .scene__what").b;
  const base = H - (small ? 40 : 64);
  const hours = 16;
  const width = (W - 2 * edge) / hours;
  const most = 13;
  const r = Math.min(width * 0.42, ((base - top - 30) / most / 2) * 0.94);
  const spare = eyes.filter((e) => !today.some((t) => t[2] === e.id));
  const used = new Set();
  const stack = {};
  plan.day = { base, width, hours, marks: [] };
  for (const e of eyes) e.places[5] = { x: e.places[0].x, y: H + 80, r: 6, open: 0 };
  for (const [at, urgent, id] of today) {
    let e = eyes.find((x) => x.id === id && !used.has(x)) ?? spare.shift();
    if (!e) continue;
    used.add(e);
    const hour = Number(at.slice(0, 2));
    const n = (stack[hour] = (stack[hour] ?? 0) + 1);
    e.places[5] = { x: edge + width * (hour + 0.5), y: base - 6 - r - (n - 1) * 2 * r * 1.05, r, open: 1, urgent };
    if (urgent) plan.day.marks.push({ e, at });
  }
}

function layout() {
  const box = canvas.getBoundingClientRect();
  const dpr = Math.min(devicePixelRatio || 1, 2);
  W = box.width;
  H = box.height;
  small = W < 700;
  edge = parseFloat(getComputedStyle(scenes[0]).paddingLeft);
  canvas.width = Math.round(W * dpr);
  canvas.height = Math.round(H * dpr);
  c.setTransform(dpr, 0, 0, dpr, 0, 0);
  crowd();
  answer();
  plugged(2);
  plugged(3);
  close();
  day();
  iris = undefined;
  label();
}

/** Names below the ones that were found. */
function label() {
  names.replaceChildren(
    ...eyes.filter((e) => e.rdp).map((e) => {
      const at = e.places[1];
      const p = document.createElement("p");
      p.innerHTML = "<b></b><span></span>";
      p.firstChild.textContent = e.name;
      p.lastChild.textContent = e.ip;
      p.style.transform = small ? `translate(${at.x}px, ${at.y + at.r + 6}px) translateX(-50%)` : `translate(${at.x - at.r}px, ${at.y + at.r + 14}px)`;
      return p;
    }),
  );
}

let iris;
/** What it said, in rings. Drawn once, since it's a lot of letters. */
function drawIris(r) {
  const dpr = Math.min(devicePixelRatio || 1, 2);
  const size = Math.ceil(r * 2 * dpr);
  const rings = said.map((_, i) => {
    const ring = document.createElement("canvas");
    ring.width = ring.height = size;
    const k = ring.getContext("2d");
    k.scale(dpr, dpr);
    k.translate(r, r);
    const at = r * (0.94 - i * 0.079);
    const font = r * 0.046;
    k.font = `600 ${font}px "Martian Mono Variable", monospace`;
    k.fillStyle = "#000";
    k.textAlign = "center";
    k.textBaseline = "middle";
    const wide = k.measureText("0").width * 1.02;
    const fits = Math.floor((2 * Math.PI * at) / wide);
    // One after the other until the ring is full. It ends with a word, and what's left over is the gap before the first.
    const all = said.map((_, k) => said[(i + k) % said.length]).join("    ");
    const line = all.slice(0, fits - 3).replace(/ +\S*$/, "").padEnd(fits);
    for (let n = 0; n < line.length; n++) {
      if (line[n] === " ") continue;
      k.save();
      k.rotate((n / line.length) * 2 * Math.PI);
      k.fillText(line[n], 0, -at);
      k.restore();
    }
    return ring;
  });
  return { r, rings };
}

const pointer = { x: 0, y: 0, here: false };
let started = 0;

/** Which scene, and how far it has gone over into the next one. */
function where() {
  const box = story.getBoundingClientRect();
  const each = (box.height - H) / (scenes.length - 1 + 0.4);
  const s = clamp((canvas.getBoundingClientRect().top - box.top) / each, 0, scenes.length - 1);
  const i = Math.floor(s);
  const f = s - i;
  return { i, go: clamp((f - 0.42) / 0.5), s };
}

/** The white, the iris and the pupil, which is nearer to whoever looks and so moves a little further. */
function eye(x, y, r, open, gx, gy, { white, iris, pupil }, k = 1) {
  const ry = Math.max(r * open, Math.max(1.25, r * 0.07));
  c.fillStyle = white;
  c.beginPath();
  c.ellipse(x, y, r, ry, 0, 0, 7);
  c.fill();
  if (open < 0.12) return;
  c.save();
  c.clip();
  c.fillStyle = iris;
  c.beginPath();
  c.arc(x + gx * r * 0.36 * k, y + gy * r * 0.36 * k, r * 0.6, 0, 7);
  c.fill();
  c.fillStyle = pupil;
  c.beginPath();
  c.arc(x + gx * r * 0.45 * k, y + gy * r * 0.45 * k, r * 0.32, 0, 7);
  c.fill();
  c.restore();
}

const line = (color, width, draw) => {
  c.strokeStyle = color;
  c.lineWidth = width;
  c.beginPath();
  draw();
  c.stroke();
};

/** The end of the cable while somebody has it, and where it was let go. It goes back to where the scene wants it. */
let held;
let loose;

/** Where the end of the cable is, and whether it's in. pull is how far the scene has taken it out. */
function plug(pull, dt) {
  const { to, p } = plan;
  const rest = { x: mix(to.x, to.x + (small ? -p * 1.6 : p * 0.4), pull), y: mix(to.y, to.y - (small ? p * 1.5 : p * 1.9), ease(clamp(pull * 1.2))) };
  if (held) loose = { ...held };
  else if (loose) {
    const back = 1 - Math.exp(-dt * 9);
    loose = { x: mix(loose.x, rest.x, back), y: mix(loose.y, rest.y, back) };
    if (Math.hypot(loose.x - rest.x, loose.y - rest.y) < 1) loose = undefined;
  }
  const end = loose ?? rest;
  return { ...end, out: Math.hypot(end.x - to.x, end.y - to.y) > p * 0.45 };
}

/** The two switches, and the cable between them. */
function drawSwitches(show, end) {
  const { office, house, from, to, p, guests } = plan;
  c.globalAlpha = show;
  for (const s of [office, house]) {
    c.fillStyle = "#2b2b2b";
    c.fillRect(s.x, s.y, s.w, s.h);
    c.fillStyle = "#000";
    for (let n = 1; n <= s.ports; n++) {
      const at = s.at(n);
      c.fillRect(at.x - p * 0.45, at.y - p * 0.45, p * 0.9, p * 0.9);
    }
    c.fillStyle = "#fff";
    c.font = `800 ${small ? 15 : 21}px "Archivo Variable", sans-serif`;
    if ("fontStretch" in c) c.fontStretch = "expanded";
    c.textAlign = "left";
    c.textBaseline = "alphabetic";
    c.fillText(s.name, s.x, s.y + s.h + (small ? 20 : 30));
  }
  // The guests, over the air.
  c.setLineDash([3, 6]);
  line("#a3a3a3", 1.5, () => {
    c.moveTo(guests.ap.x, office.y + office.h + 2);
    c.lineTo(guests.ap.x, guests.y - p * 0.6);
    c.moveTo(guests.x, guests.y - p * 0.6);
    c.lineTo(Math.max(guests.x + guests.w, guests.ap.x), guests.y - p * 0.6);
  });
  c.setLineDash([]);
  c.fillStyle = "#000";
  for (const at of [from, to]) c.fillRect(at.x - p * 0.45, at.y - p * 0.45, p * 0.9, p * 0.9);
  const color = end.out ? RED : "#fff";
  c.lineCap = "round";
  line(color, small ? 5 : 9, () => {
    c.moveTo(from.x, from.y);
    const sag = Math.max((small ? 0.9 : 1.3) * p, (Math.hypot(to.x - from.x, to.y - from.y) - Math.hypot(end.x - from.x, end.y - from.y)) * 0.6);
    c.bezierCurveTo(from.x + (small ? 0 : p * 1.1), from.y + sag, end.x + (small ? 0 : p * 1.1), end.y - sag * 0.9, end.x, end.y);
  });
  c.lineCap = "butt";
  for (const [x, y] of [[from.x, from.y], [end.x, end.y]]) {
    c.fillStyle = color;
    const q = p * 0.44;
    c.fillRect(x - q, y - q, 2 * q, 2 * q);
    c.fillStyle = "#000";
    c.fillRect(x - q * 0.5, y - q * 0.5, q, q);
  }
  c.globalAlpha = 1;
}

function drawDay(show) {
  const { base, width, hours } = plan.day;
  c.globalAlpha = show;
  c.fillStyle = "#000";
  c.fillRect(edge, base, W - 2 * edge, small ? 3 : 8);
  c.font = `600 ${small ? 11 : 16}px "Archivo Variable", sans-serif`;
  c.textBaseline = "top";
  for (let h = 0; h < hours; h += small ? 4 : 2) {
    c.textAlign = h ? "center" : "left";
    c.fillText(h === 0 ? "midnight" : h === 12 ? "noon" : h < 12 ? `${h} AM` : `${h - 12} PM`, h ? edge + width * (h + 0.5) : edge, base + (small ? 10 : 18));
  }
  c.globalAlpha = 1;
}

/** The one eye that somebody looks at closely. big says how far it has come. */
function drawTank(x, y, r, open, big, g, go, now) {
  eye(x, y, r, open, tank.gx, tank.gy, big > 0.02 ? { white: RED, iris: RED, pupil: "#000" } : open < 0.12 ? { ...g.of, white: g.line } : g.of, mix(1, 0.22, big));
  if (big < 0.6 || r < 100) return;
  if (!iris || Math.abs(iris.r - plan.iris.r) > 1) iris = drawIris(plan.iris.r);
  const spin = still.matches ? 0 : (scrollY / H) * 0.35 + now * 0.00003;
  const before = c.globalAlpha;
  c.globalAlpha = clamp((big - 0.6) / 0.3) * (1 - clamp(go / 0.5));
  iris.rings.forEach((ring, n) => {
    c.save();
    c.translate(x, y);
    c.rotate((n % 2 ? -1 : 1) * (spin + go) * (0.6 + n * 0.12));
    c.drawImage(ring, -r, -r, 2 * r, 2 * r);
    c.restore();
  });
  c.globalAlpha = before;
}

let last = 0;
let asked = false;
let socket = false; // whether the end of the cable can be taken now
function frame(now) {
  asked = false;
  const dt = Math.min(50, now - last) / 1000;
  last = now;
  const { i, go } = where();
  const next = Math.min(i + 1, scenes.length - 1);
  const t = ease(go);
  const [A, B] = [grounds[i], grounds[next]];
  let moving = false;

  // The next ground opens like a pupil, out of an eye.
  const middle = i === 0 ? { x: W - 1.2 * edge, y: H * 0.5 } : i === 4 ? plan.iris : { x: tank.places[i].x, y: tank.places[i].y };
  const far = Math.hypot(Math.max(middle.x, W - middle.x), Math.max(middle.y, H - middle.y)) + 10;
  const from = i === 4 ? plan.iris.r : 0;
  const wipe = A.ground === B.ground ? 0 : t === 0 ? 0 : mix(from, far, t);
  c.fillStyle = A.ground;
  c.fillRect(0, 0, W, H);
  if (wipe) {
    c.fillStyle = B.ground;
    c.beginPath();
    c.arc(middle.x, middle.y, wipe, 0, 7);
    c.fill();
  }

  const over = (scene, early = 0.35) => (i === scene ? 1 - clamp(go / early) : next === scene ? clamp((go - (1 - early)) / early) : 0);
  const wired = i === 1 ? over(2) : i === 2 ? 1 : i === 3 ? 1 - clamp(go / 0.4) : 0;
  const pull = i === 2 ? ease(clamp((go - 0.25) / 0.6)) : i >= 3 ? 1 : 0;
  const end = plug(pull, dt);
  if (wired > 0) drawSwitches(wired, end);
  const taken = wired > 0 && (held || loose);
  if (over(5) > 0) drawDay(over(5));

  const since = started ? (now - started) / 1000 : 0;
  const look = pointer.here ? pointer : focus(i, go);
  const drawn = eyes.map((e) => {
    const [a, b] = [e.places[i], e.places[next]];
    const own = ease(clamp((go * 1.3 - (e.i / eyes.length) * 0.3)));
    const x = mix(a.x, b.x, own);
    const y = mix(a.y, b.y, own);
    const r = mix(a.r, b.r, own);
    // The sweep goes through the addresses in their order.
    const swept = still.matches ? 1 : clamp((since - 0.25 - (e.i / eyes.length) * 1.5) / 0.28);
    let open = mix(a.open, b.open, i === 2 && e.sw === 1 ? clamp((go - 0.45 - e.port * 0.03) / 0.12) : own);
    if (e.sw === 1) {
      // Without the cable, they close one after the other. It comes back the same way.
      const wants = end.out ? 0 : 1;
      if (taken) e.cut = clamp((e.cut ?? open) + (wants ? 1 : -1) * dt * (3 + e.port * 0.35));
      else if (e.cut !== undefined && Math.abs(e.cut - open) < 0.05) e.cut = undefined;
      else if (e.cut !== undefined) e.cut += Math.sign(open - e.cut) * Math.min(dt * 5, Math.abs(open - e.cut));
      open = e.cut ?? open;
    }
    if (i === 0) open = Math.max(open * swept, 0);
    if (swept < 1) moving = true;
    if (e.blink > 0) {
      open *= Math.abs(Math.cos(clamp(e.blink) * Math.PI));
      e.blink = Math.max(0, e.blink - dt * 5.5);
      moving = true;
    }
    return { e, x, y, r, open, own, urgent: (b.urgent && own > 0.5) || a.urgent };
  });

  drawn.sort((a, b) => (a.e === tank) - (b.e === tank));
  const quick = (e) => (still.matches ? 1 : 1 - Math.exp(-dt * (7 + (e.i % 5) * 1.6)));
  for (const { e, x, y, r } of drawn) {
    const [dx, dy] = [look.x - x, look.y - y];
    const away = Math.hypot(dx, dy) + r * 0.9;
    const k = quick(e);
    e.gx += (dx / away - e.gx) * k;
    e.gy += (dy / away - e.gy) * k;
    if (Math.abs(dx / away - e.gx) + Math.abs(dy / away - e.gy) > 0.004) moving = true;
  }
  const all = (g) => {
    for (const { e, x, y, r, open, own, urgent } of drawn) {
      if (y - r > H + 4 || x - r > W + 4) continue;
      if (e === tank && (i === 4 || (i === 3 && go > 0))) {
        drawTank(x, y, r, open, i === 4 ? 1 : own, g, i === 4 ? go : 0, now);
        continue;
      }
      let of = urgent ? dark : g.of;
      if (open < 0.12) of = { ...of, white: g.line };
      eye(x, y, r, open, e.gx, e.gy, of);
    }
  };
  // While the next ground opens, whoever is on its edge has both colors.
  if (!wipe) all(A);
  else for (const [g, rule] of [[A, "evenodd"], [B, "nonzero"]]) {
    c.save();
    c.beginPath();
    if (g === A) c.rect(0, 0, W, H);
    c.arc(middle.x, middle.y, wipe, 0, 7);
    c.closePath();
    c.clip(rule);
    all(g);
    c.restore();
  }
  for (const d of drawn) d.r = Math.max(d.r, 14);
  shown = drawn;
  socket = wired > 0.8 ? end : undefined;
  names.style.opacity = over(1, 0.22);
  scenes.forEach((scene, n) => {
    const shows = over(n, n === 0 || n === i ? 0.3 : 0.4);
    scene.toggleAttribute("data-here", shows > 0.5);
    scene.style.opacity = shows;
  });
  typed.textContent = still.matches || i > 0 ? "port:3389" : "port:3389".slice(0, Math.round(clamp((go - 0.7) / 0.28) * 9));
  point(i, go);

  // Now and then, one of them blinks.
  if (!still.matches && Math.random() < dt * 1.1) eyes[Math.floor(Math.random() * eyes.length)].blink = 1;
  if (visible && (!still.matches || moving)) again();
}

/** Where they look as long as there's no pointer: at what the scene is about. */
function focus(i, go) {
  const at = go > 0.5 ? i + 1 : i;
  if (at === 0) return plan.button;
  if (at === 1) return { x: W * 0.5, y: rect(1, ".ask").b };
  if (at === 2 || at === 3) return loose ?? plan.to;
  return { x: W * 0.3, y: H * 0.5 };
}

let shown = [];
let visible = true;
const again = () => {
  if (!started) return;
  if (!asked) requestAnimationFrame(frame);
  asked = true;
};

/** Says who's under the pointer. */
function point(i, go) {
  const hit = pointer.here && !held && !go && i !== 4 && i !== 1 ? shown.find((d) => d.open > 0.5 && Math.hypot(d.x - pointer.x, d.y - pointer.y) < d.r) : undefined;
  tag.hidden = !hit;
  canvas.style.cursor = held ? "grabbing" : reaches() ? "grab" : hit ? "pointer" : "";
  canvas.dataset.device = hit?.e.id ?? "";
  if (!hit) return;
  tag.firstChild.textContent = hit.e.name;
  tag.lastChild.textContent = hit.e.name === hit.e.ip ? "" : hit.e.ip;
  const right = hit.x > W * 0.7;
  tag.style.transform = `translate(${right ? hit.x + hit.r : hit.x - hit.r}px, ${hit.y - hit.r - 10}px) translate(${right ? "-100%" : "0"}, -100%)`;
}

const reaches = () => socket && pointer.here && Math.hypot(socket.x - pointer.x, socket.y - pointer.y) < plan.p * 0.75;

addEventListener("pointermove", (e) => {
  if (e.pointerType === "touch") return;
  const box = canvas.getBoundingClientRect();
  Object.assign(pointer, { x: e.clientX - box.left, y: e.clientY - box.top, here: true });
  if (held) held = { x: pointer.x, y: pointer.y };
  again();
}, { passive: true });
canvas.addEventListener("pointerdown", (e) => {
  if (e.pointerType === "touch" || !reaches()) return;
  held = { x: pointer.x, y: pointer.y };
  canvas.setPointerCapture(e.pointerId);
  again();
});
for (const over of ["pointerup", "pointercancel"]) canvas.addEventListener(over, () => {
  held = undefined;
  again();
});
document.addEventListener("pointerleave", () => (pointer.here = false));
canvas.addEventListener("click", () => {
  if (canvas.dataset.device) location.href = `demo/device/dev_${canvas.dataset.device}`;
});
addEventListener("scroll", again, { passive: true });
addEventListener("resize", () => {
  layout();
  seek();
  again();
});
new IntersectionObserver(([entry]) => {
  visible = entry.isIntersecting;
  if (visible) again();
}).observe(canvas);

// Whoever goes through the links with the keyboard gets to the scene that they're in.
story.addEventListener("focusin", (e) => {
  const n = scenes.indexOf(e.target.closest(".scene"));
  if (n < 0 || scenes[n].hasAttribute("data-here")) return;
  const box = story.getBoundingClientRect();
  scrollTo({ top: scrollY + box.top - (innerHeight - H) + (n * (box.height - H)) / (scenes.length - 1 + 0.4), behavior: "instant" });
});

function seek() {
  const b = rect(0, ".button");
  plan.button = { x: (b.x + b.r) / 2, y: (b.y + b.b) / 2 };
}

// The demo itself, once somebody wants it: it's the whole web UI.
const live = document.querySelector(".live");
live.querySelector("button").addEventListener("click", () => {
  const frame = document.createElement("iframe");
  frame.src = "demo/?q=port%3A3389";
  frame.title = "The demo of Panoptes";
  live.querySelector(".live__screen").replaceChildren(frame);
  live.querySelector("button").remove();
  frame.focus();
});
document.querySelector(".copy").addEventListener("click", async ({ currentTarget: button }) => {
  const commands = [...document.querySelector("pre code").childNodes].filter((n) => n.nodeType === 3).map((n) => n.data).join("");
  await navigator.clipboard.writeText(commands.replace(/ +\n/g, "\n"));
  button.textContent = "Copied";
  setTimeout(() => (button.textContent = "Copy"), 2000);
});

document.documentElement.classList.add("moves");
await document.fonts.ready;
await Promise.all([document.fonts.load('800 20px "Archivo Variable"'), document.fonts.load('600 20px "Martian Mono Variable"')]);
layout();
seek();
started = performance.now();
again();
