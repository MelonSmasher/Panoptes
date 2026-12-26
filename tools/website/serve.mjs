// Serves a built website the way GitHub Pages does, on this machine only: node serve.mjs OUT [PORT]
import { existsSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";
import { pathToFileURL } from "node:url";

const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".webp": "image/webp", ".png": "image/png", ".txt": "text/plain; charset=utf-8" };
const isFile = (path) => existsSync(path) && statSync(path).isFile();

/** The file for an address below /Panoptes/, or where it leads instead. */
export function answer(out, pathname) {
  if (pathname === "/Panoptes") return { status: 301, to: "/Panoptes/" };
  if (!pathname.startsWith("/Panoptes/")) return { status: 404 };
  const path = join(out, normalize(decodeURIComponent(pathname.slice("/Panoptes".length))));
  if (isFile(path)) return { status: 200, file: path };
  if (isFile(`${path}.html`)) return { status: 200, file: `${path}.html` };
  if (isFile(join(path, "index.html"))) return pathname.endsWith("/") ? { status: 200, file: join(path, "index.html") } : { status: 301, to: `${pathname}/` };
  return { status: 404, file: [join(out, "404.html")].find(isFile) };
}

export function serve(out, port = 0) {
  const server = createServer((request, response) => {
    const { pathname, search } = new URL(request.url, "http://localhost");
    const { status, file, to } = answer(out, pathname);
    response.writeHead(status, to ? { location: to + search } : { "content-type": types[extname(file ?? "")] ?? "application/octet-stream" });
    response.end(file && readFileSync(file));
  });
  return new Promise((done) => server.listen(port, "127.0.0.1", () => done(server)));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = await serve(process.argv[2], Number(process.argv[3] ?? 8420));
  console.log(`http://127.0.0.1:${server.address().port}/Panoptes/`);
}
