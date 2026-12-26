// Whether a built website is whole: node check.mjs OUT CHROME
//
// First the files: every link and picture leads somewhere, also those to this repository on GitHub, and the commands are the README's.
// Then it's opened in a browser, served as GitHub Pages does it: the page, the demo, and addresses in the demo that have no file.
// Nothing may ask another server. CHROME is a Chrome or Chromium. It needs nothing but Node.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { answer, serve } from "./serve.mjs";

const [out, chrome] = process.argv.slice(2);
const root = join(import.meta.dirname, "../..");
const site = "https://melonsmasher.github.io";
const repository = "https://github.com/MelonSmasher/Panoptes";
const problems = [];
const text = (file) => readFileSync(file, "utf8");

// --- The files ---
const files = readdirSync(out, { recursive: true }).map((f) => join(out, f));
for (const file of files.filter((f) => /\.(html|css)$/.test(f))) {
  const name = relative(out, file);
  const found = text(file);
  // The address that it has on GitHub Pages. 404.html is shown at any, so its links have to begin at the top.
  const at = new URL(`/Panoptes/${name}`, site);
  const links = [...found.matchAll(/\s(?:href|src|srcset|content)="([^"]*)"|url\(["']?([^"')]+)["']?\)/g)].map((m) => m[1] ?? m[2]);
  for (const link of links) {
    const isContent = found.includes(`content="${link}"`);
    if (link.startsWith("data:") || (isContent && !link.startsWith("https://"))) continue;
    const to = new URL(link, at);
    if (to.href === repository) continue;
    if (to.href.startsWith(`${repository}/blob/main/`)) {
      if (!existsSync(join(root, to.pathname.split("/blob/main/")[1]))) problems.push(`${name}: ${link} isn't in the repository`);
    } else if (to.origin !== site) problems.push(`${name} has something from another server: ${link}`);
    else if (name === "404.html" && !link.startsWith("/")) problems.push(`404.html: ${link} only works from one address`);
    else if (answer(out, to.pathname).status === 404) problems.push(`${name}: ${link} leads nowhere`);
    else if (link.startsWith("#") && !found.includes(`id="${link.slice(1)}"`)) problems.push(`${name}: there's no ${link}`);
  }
}
for (const needed of ["404.html", "missing.html", "share.png", "demo/index.html"]) if (!existsSync(join(out, needed))) problems.push(`${needed} is missing`);
const page = text(join(out, "index.html"));
const plain = (html) => html.replace(/<[^>]+>/g, "").replaceAll("&amp;", "&").replaceAll("&quot;", '"').trim();
const readme = text(join(root, "README.md"));
const commands = plain(/<pre[^>]*>([\s\S]*?)<\/pre>/.exec(page)[1]).split("\n");
for (const command of commands) if (!readme.includes(command)) problems.push(`the README doesn't have the command "${command}"`);

// --- In a browser ---
// What has to be on each. The demo's addresses with a file, the first ones, are those that the page links to.
const visits = [
  ["/Panoptes/", /What’s on\s+my network\?/],
  ["/Panoptes/demo", /Needs a look/],
  ...[...new Set([...page.matchAll(/href="(demo\/[^"]+)"/g)].map(([, link]) => link))].map((link) => [`/Panoptes/${link}`, /Sample data/]),
  ["/Panoptes/demo/device/dev_02/timeline", /tank/],
  ["/Panoptes/demo/?q=port%3A22", /devices? with port 22/],
  ["/Panoptes/demo/settings/switches", /sw-office/],
  ["/Panoptes/demo/nowhere", /There's no page at this address/],
  ["/Panoptes/nowhere", /There's no page\s+at this address/],
];

const server = await serve(out);
const origin = `http://127.0.0.1:${server.address().port}`;
const profile = mkdtempSync(join(tmpdir(), "website-"));
const browser = spawn(chrome, ["--headless", "--no-sandbox", "--disable-gpu", "--disable-background-networking", "--no-first-run", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
const address = await new Promise((done, no) => {
  let said = "";
  browser.stderr.on("data", (d) => {
    said += d;
    const found = /DevTools listening on (ws:\S+)/.exec(said);
    if (found) done(found[1]);
  });
  browser.on("error", no);
  browser.on("exit", () => no(new Error(`${chrome} ended: ${said.slice(0, 500)}`)));
});

/** One tab, in Chrome's own protocol. */
async function open() {
  const { webSocketDebuggerUrl } = await (await fetch(`${address.replace("ws:", "http:").split("/devtools")[0]}/json/new?about:blank`, { method: "PUT" })).json();
  const socket = new WebSocket(webSocketDebuggerUrl);
  await new Promise((done) => socket.addEventListener("open", done, { once: true }));
  const waiting = new Map();
  const events = [];
  let last = 0;
  socket.addEventListener("message", ({ data }) => {
    const said = JSON.parse(data);
    if (said.id) waiting.get(said.id)(said.result);
    else events.push(said);
  });
  const call = (method, params = {}) =>
    new Promise((done) => {
      waiting.set(++last, done);
      socket.send(JSON.stringify({ id: last, method, params }));
    });
  for (const what of ["Page", "Network", "Runtime", "Log"]) await call(`${what}.enable`);
  const read = async () => (await call("Runtime.evaluate", { expression: "document.body?.innerText ?? ''" }))?.result?.value ?? "";
  /** Waits until it says that, for 15 seconds at most. */
  const says = async (what) => {
    for (let i = 0; i < 150; i++) {
      if (what.test(await read())) return true;
      await new Promise((done) => setTimeout(done, 100));
    }
    return false;
  };
  return { call, says, events, close: () => socket.close() };
}

async function visit([path, what]) {
  const tab = await open();
  for (const [how, go] of [["opened", () => tab.call("Page.navigate", { url: origin + path })], ["loaded again", () => tab.call("Page.reload")]]) {
    await go();
    await new Promise((done) => setTimeout(done, 400));
    if (!(await tab.says(what))) problems.push(`${path}, ${how}: it doesn't say ${what}`);
  }
  for (const { method, params } of tab.events) {
    if (method === "Network.requestWillBeSent" && !params.request.url.startsWith(`${origin}/`) && !/^(data|blob):/.test(params.request.url)) problems.push(`${path} asks another server: ${params.request.url}`);
    if (method === "Network.responseReceived" && params.response.status >= 400 && params.type !== "Document") problems.push(`${path}: ${params.response.url} answers ${params.response.status}`);
    if (method === "Runtime.exceptionThrown") problems.push(`${path}: ${params.exceptionDetails.exception?.description ?? params.exceptionDetails.text}`);
    if (method === "Log.entryAdded" && params.entry.level === "error" && params.entry.source !== "network") problems.push(`${path}: ${params.entry.text}`);
  }
  tab.close();
}

try {
  const todo = [...visits];
  await Promise.all(Array.from({ length: 4 }, async () => {
    for (let next = todo.shift(); next; next = todo.shift()) await visit(next);
  }));
} finally {
  browser.removeAllListeners("exit");
  const ended = new Promise((done) => browser.once("exit", done));
  browser.kill();
  await ended;
  server.close();
  rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
}
for (const problem of new Set(problems)) console.error(problem);
console.log(problems.length ? `${new Set(problems).size} problems` : `whole: ${files.length} files, ${visits.length} addresses opened twice`);
process.exitCode = problems.length ? 1 : 0;
