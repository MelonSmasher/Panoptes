// Takes the pictures of the product for the page, from the built sample: pictures.mjs SAMPLE OUT [NAME...], in a browser without a network.
// Each is a part of a real page, at three widths and in both themes. Where it begins and ends goes by what's on the page.
// readme-home and readme-map are for docs/pictures: whole pages with their menu, in one size.
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, join } from "node:path";

const { chromium } = await import(process.env.PLAYWRIGHT ?? "playwright-core");
const [sample, out, ...only] = process.argv.slice(2);
const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".webp": "image/webp" };

const press = (name) => async (page) => {
  await page.getByRole("button", { name }).first().click();
  await page.waitForTimeout(400);
};
const pull = async (page) => {
  await press(/sw-warehouse/)(page);
  await press("What if I pull this?")(page);
};

// from and to: a selector or the beginning of a text, which edge of it, and how many pixels further.
const main = ["#main", "top", 0];
const pictures = {
  strips: { path: "/", from: [".strips", "top", 0], to: [".strips", "bottom", 0], themes: ["light"] },
  results: { path: "/?q=port%3A3389", from: main, to: { 1440: [".result:nth-child(3)", "bottom", 0], 900: [".result:nth-child(2)", "bottom", 0], 390: [".result:nth-child(2)", "bottom", 0] } },
  map: { path: "/map/site_office", from: main, to: { 1440: ["=New or wrong, in that port", "bottom", 8], 900: ["=22 more ports", "bottom", 8], 390: ["=22 more ports", "bottom", 8] } },
  device: { path: "/device/dev_02", from: main, to: { 1440: ["=Everything it said", "bottom", 12], 900: ["=VLAN 10 clients", "bottom", 24], 390: ["=VLAN 10 clients", "bottom", 24] } },
  pull: { path: "/map/site_office", act: pull, from: [".chosen", "top", 0], to: ["table[aria-label='On sw-warehouse']", "bottom", 4] },
  events: { path: "/monitor/events", from: ["=33", "top", -6], to: ["=Were recognized", "bottom", 14] },
};

const readme = {
  "readme-home": { path: "/", from: ["body", "top", 0], to: ["=All saved searches", "bottom", 40] },
  "readme-map": { path: "/map/site_office", from: ["body", "top", 0], to: ["=New or wrong, in that port", "bottom", 32] },
};

/** Runs in the page. */
function edge([what, side, more]) {
  const all = [...document.querySelectorAll(what.startsWith("=") ? "#main *" : what)];
  const found = what.startsWith("=") ? all.filter((e) => e.textContent.trim().startsWith(what.slice(1)) && e.getBoundingClientRect().height > 0).sort((a, b) => a.textContent.length - b.textContent.length)[0] : all[0];
  if (!found) throw new Error(`${what} isn't on the page`);
  return Math.round(found.getBoundingClientRect()[side] + scrollY + more);
}

/** Runs in the page. The sample has a device with a hostile name. Whoever sees Panoptes for the first time takes it for a mistake of ours, so it's left out here. */
function withoutHostile() {
  for (const e of document.querySelectorAll(".strip__name, .board__name, .lines li")) if (e.textContent.includes("Free Wi-Fi")) e.remove();
  const line = [...document.querySelectorAll("#main *")].filter((e) => /^Behind it: Free Wi-Fi/.test(e.textContent.trim())).sort((a, b) => a.textContent.length - b.textContent.length)[0];
  line?.remove();
}

/** Runs in the page. Whether it's in the picture all the same. */
const hostileBetween = ([top, bottom]) =>
  [...document.querySelectorAll("#main *")].some((e) => e.children.length === 0 && e.textContent.includes("Free Wi-Fi") && e.getBoundingClientRect().bottom + scrollY > top && e.getBoundingClientRect().top + scrollY < bottom);

const jobs = [];
for (const width of [1440, 900, 390]) {
  for (const theme of ["light", "dark"]) {
    for (const [name, picture] of Object.entries(pictures)) if ((!only.length || only.includes(name)) && (picture.themes ?? [theme]).includes(theme)) jobs.push({ width, theme, name, ...picture });
  }
}

for (const [name, picture] of Object.entries(readme)) if (!only.length || only.includes(name)) jobs.push({ width: 1440, theme: "dark", scale: 1, name, ...picture });

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
let failed = 0;
async function take({ width, theme, scale = 2, name, path, act, from, to }) {
  const context = await browser.newContext({ viewport: { width, height: 3200 }, deviceScaleFactor: scale, reducedMotion: "reduce", timezoneId: "America/New_York", locale: "en-US" });
  await context.addInitScript((theme) => {
    localStorage.setItem("panoptes.theme", theme);
    sessionStorage.setItem("panoptes.sample-session", "sam");
  }, theme);
  await context.route("**/*", (route) => {
    const asked = join(sample, decodeURIComponent(new URL(route.request().url()).pathname));
    const file = existsSync(asked) && statSync(asked).isFile() ? asked : join(sample, "index.html");
    return route.fulfill({ body: readFileSync(file), contentType: types[extname(file)] });
  });
  const page = await context.newPage();
  try {
    await page.clock.setFixedTime(new Date("2026-12-22T15:42:00-05:00"));
    await page.goto(`http://localhost${path}`);
    await page.waitForTimeout(900);
    await act?.(page);
    await page.evaluate(() => document.fonts.ready);
    await page.evaluate(withoutHostile);
    const top = await page.evaluate(edge, from);
    const bottom = await page.evaluate(edge, Array.isArray(to) ? to : to[width]);
    if (await page.evaluate(hostileBetween, [top, bottom])) throw new Error("the hostile name is still in it");
    await page.screenshot({ path: join(out, `${name}-${width}-${theme}.png`), clip: { x: 0, y: top, width, height: bottom - top } });
  } catch (error) {
    failed++;
    console.error(`${name} at ${width}, ${theme}: ${error.message.split("\n")[0]}`);
  }
  await context.close();
}
/** The picture that others show for a link to the page: how the page begins, with all eyes open. */
async function share() {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, reducedMotion: "reduce" });
  const here = import.meta.dirname;
  await page.route("**/*", (route) => {
    const { pathname } = new URL(route.request().url());
    const file = [join(here, "page", pathname), join(fonts, pathname.split("/").at(-1)), join(fonts, "../../martian-mono/files", pathname.split("/").at(-1))].find((f) => existsSync(f) && statSync(f).isFile());
    return file ? route.fulfill({ body: readFileSync(file), contentType: types[extname(file)] }) : route.abort();
  });
  await page.goto("http://localhost/index.html");
  await page.waitForSelector(".moves");
  await page.waitForTimeout(900);
  await page.screenshot({ path: join(out, "share.png") });
  await page.close();
}
const fonts = process.env.FONTS ?? join(import.meta.dirname, "../../web/node_modules/@fontsource-variable/archivo/files");
if (!only.length || only.includes("share")) await share();
await Promise.all(
  Array.from({ length: 5 }, async () => {
    for (let job = jobs.shift(); job; job = jobs.shift()) await take(job);
  }),
);
await browser.close();
process.exitCode = failed ? 1 : 0;
