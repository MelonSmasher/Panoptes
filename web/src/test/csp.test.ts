// Whatever a device says, no browser may run it. React and the policy in index.html each see to that, and this
// makes sure that nobody goes around the one or loosens the other without noticing.

import { loadEnv } from "vite";
import { expect, test } from "vitest";

const code = import.meta.glob<string>(["../**/*.{ts,tsx}", "!../**/*.test.{ts,tsx}", "!../gen/**", "!./**"], { eager: true, query: "?raw", import: "default" });
const [index] = Object.values(import.meta.glob<string>("../../index.html", { eager: true, query: "?raw", import: "default" }));

test("nothing turns text into HTML or code", () => {
  const ways = /dangerouslySetInnerHTML|\b(inner|outer)HTML\b|insertAdjacentHTML|setHTMLUnsafe|parseHTMLUnsafe|createContextualFragment|DOMParser|srcdoc|document\.write|javascript:|\beval\(|new Function\(/i;
  expect(Object.keys(code).length).toBeGreaterThan(100);
  const found = Object.entries(code).flatMap(([file, text]) => text.split("\n").flatMap((line, i) => (ways.test(line) ? [`${file}:${i + 1}: ${line.trim()}`] : [])));
  expect(found, "show it as text, with Untrusted").toEqual([]);
});

test("the policy allows nothing but our own files", () => {
  const policy = loadEnv("production", ".", "VITE_")["VITE_CSP"] ?? "";
  const directives = Object.fromEntries(policy.split(";").map((d) => [d.trim().split(" ")[0], d.trim().split(" ").slice(1).join(" ")]));
  // With anything more in here, such as 'unsafe-inline' or another host, a hostile page title is one mistake away
  // from running in the browser of an administrator.
  expect(directives).toEqual({
    "default-src": "'none'",
    "script-src": "'self'",
    "style-src": "'self'",
    "font-src": "'self'",
    "img-src": "'self'",
    "connect-src": "'self'",
    "base-uri": "'none'",
    "form-action": "'none'",
  });
});

test("the policy comes before anything that it's for", () => {
  const page = new DOMParser().parseFromString(index!, "text/html");
  const meta = page.querySelector('meta[http-equiv="Content-Security-Policy"]');
  expect(meta?.getAttribute("content")).toBe("%VITE_CSP%");
  for (const loads of page.querySelectorAll("script, link, style")) {
    expect(meta!.compareDocumentPosition(loads) & Node.DOCUMENT_POSITION_FOLLOWING, loads.outerHTML).toBeTruthy();
  }
});
