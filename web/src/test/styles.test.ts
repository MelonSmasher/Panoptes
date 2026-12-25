// A page's styles are loaded with the page. If it shows a part that has its styles from somewhere else, it only
// looks right once somebody has been there, and nobody notices who starts there every morning.

import { expect, test } from "vitest";

// Vitest makes every stylesheet empty, so they're read as files. The app's own code isn't to see the types of Node.
interface Node {
  getBuiltinModule(name: "node:fs"): { readFileSync(path: string, encoding: "utf8"): string };
}
const { readFileSync } = (globalThis as unknown as { process: Node }).process.getBuiltinModule("node:fs");

const code = import.meta.glob<string>(["../**/*.{ts,tsx}", "!../**/*.test.{ts,tsx}", "!../gen/**", "!./**"], { eager: true, query: "?raw", import: "default" });
const styles = Object.keys(import.meta.glob("../**/*.css"));
const below = (path: string) => path.slice("../".length);

/** All of the app's own files, by where they are below src. */
const files = new Map([...Object.entries(code).map(([path, text]) => [below(path), text] as const), ...styles.map((path) => [below(path), readFileSync(`src/${below(path)}`, "utf8")] as const)]);

/** Where an import leads, from a file. */
const follow = (from: string, path: string): string[] => {
  const at = new URL(path, `http://x/${from}`).pathname.slice(1);
  return [at, `${at}.ts`, `${at}.tsx`, `${at}/index.ts`, `${at}/index.tsx`].filter((f) => files.has(f)).slice(0, 1);
};

/** Files, and whatever they bring with them. Other pages are only loaded once somebody goes there, so those don't count. */
function everything(from: string[]): Set<string> {
  const all = new Set(from);
  for (const file of all) {
    if (file.endsWith(".css")) continue;
    for (const [, path] of files.get(file)!.matchAll(/^(?:import|export)\s(?:[^"';]*?\sfrom\s)?"(\.[^"]+)"/gm)) for (const next of follow(file, path!)) all.add(next);
  }
  return all;
}

/** Which files have styles for a class. Only names with __ or -- in them, which can't be ordinary words. */
const styled = new Map<string, string[]>();
for (const [file, text] of files) {
  if (!file.endsWith(".css")) continue;
  for (const name of new Set([...text.matchAll(/\.([a-z][\w-]*(?:__|--)[\w-]+)/g)].map(([, name]) => name!))) styled.set(name, [...(styled.get(name) ?? []), file]);
}
const usedIn = (file: string) => new Set([...files.get(file)!.matchAll(/(?<=["'`\s])[a-z][a-z-]*(?:__|--)[a-z-]*[a-z](?=["'`\s])/g)].map(([name]) => name));

const always = everything(["main.tsx"]);
const pages = [...files].filter(([file]) => file.endsWith("/page.ts")).flatMap(([file, text]) => [...text.matchAll(/import\("(\.[^"]+)"\)/g)].flatMap(([, path]) => follow(file, path!)));

test("there are pages to look at, and styles", () => {
  expect(pages.length).toBeGreaterThan(8);
  expect(styled.size).toBeGreaterThan(200);
});

test.each(pages)("%s brings the styles of all that it shows", (page) => {
  const loaded = new Set([...always, ...everything([page])]);
  const missing = [...loaded].flatMap((file) => [...(file.endsWith(".tsx") ? usedIn(file) : [])].flatMap((name) => (styled.has(name) && !styled.get(name)!.some((f) => loaded.has(f)) ? [`${file} has ${name}, which is in ${styled.get(name)!.join(" and ")}`] : [])));
  expect(missing).toEqual([]);
});

// The other way around: styles stay once a page has been open. If another page means something else by the same name, that one looks
// wrong from then on, and only for whoever came by there before.
test("no two pages mean something of their own by the same name", () => {
  const own = new Map<string, Set<string>>();
  for (const [file, text] of files) {
    if (!file.endsWith(".css")) continue;
    for (const [, selectors] of text.replace(/\/\*[^]*?\*\//g, "").matchAll(/([^{}@;]+)\{/g)) {
      for (const selector of selectors!.split(/,(?![^(]*\))/)) {
        const [, name] = /^\s*\.([a-z][\w-]*)\s*$/.exec(selector) ?? [];
        if (name) own.set(name, (own.get(name) ?? new Set()).add(file));
      }
    }
  }
  expect(own.size).toBeGreaterThan(200);
  /** What's always there, and what's only there together. */
  const together = (all: string[]) => {
    const inPages = all.filter((file) => !always.has(file));
    return inPages.length === 0 || new Set(all.map((file) => file.slice(0, file.lastIndexOf("/")))).size === 1;
  };
  expect([...own].filter(([, all]) => all.size > 1 && !together([...all])).map(([name, all]) => `${name}: ${[...all].join(" and ")}`)).toEqual([]);
});
