// @vitest-environment node
//
// Looks at the app as it's built. Which of two rules wins is up to the order of the stylesheets then, and that's
// the order in which the code imports them. No other test sees that: Vitest makes every stylesheet empty.

// @ts-expect-error It has no types here, and it's only for this.
import { JSDOM } from "jsdom";
import { build } from "vite";
import { beforeAll, expect, test } from "vitest";

let page: Document;

beforeAll(async () => {
  const built = await build({ logLevel: "silent", build: { write: false } });
  const { output } = (Array.isArray(built) ? built[0] : built) as { output: { type: string; fileName: string; source?: string | Uint8Array }[] };
  const html = output.find((f) => f.fileName === "index.html")!.source as string;
  // What the page loads first. A page's own styles come after that.
  const sheets = [...html.matchAll(/<link rel="stylesheet"[^>]* href="\/([^"]+)"/g)].map(([, name]) => String(output.find((f) => f.fileName === name)!.source));
  // Nothing can point at anything here, so these states are classes.
  const css = sheets.join("\n").replace(/:(hover|focus-visible)/g, ".is-$1");
  const values = new Map([...css.matchAll(/(--[\w-]+):([^;}]+)/g)].reverse().map(([, name, value]) => [name!, value!]));
  const resolve = (text: string): string => text.replace(/var\((--[\w-]+)\)/g, (_, name: string) => resolve(values.get(name) ?? ""));
  page = new JSDOM(`<style>${resolve(css)}</style><main></main>`).window.document;
}, 60_000);

function looks(html: string): CSSStyleDeclaration {
  page.querySelector("main")!.innerHTML = html;
  return page.defaultView!.getComputedStyle(page.querySelector("main :last-child")!);
}

const [red, black] = ["rgb(228, 0, 15)", "rgb(0, 0, 0)"];

test("a button for what can't be undone is red, also with the pointer on it, and any other is black", () => {
  expect(looks('<button class="button button--danger">Delete it</button>').backgroundColor).toBe(red);
  const pointed = looks('<button class="button button--danger is-hover">Delete it</button>');
  expect([pointed.backgroundColor, pointed.textDecoration]).toEqual([red, "underline 2px"]);
  expect(looks('<button class="button">Save</button>').backgroundColor).toBe(black);
});

test("a field that has the focus gets the same ring as anything else", () => {
  const ring = ({ outline, outlineOffset, boxShadow }: CSSStyleDeclaration) => [outline, outlineOffset, boxShadow];
  const button = ring(looks('<button class="button is-focus-visible">Save</button>'));
  expect(button[0]).toContain("3px");
  expect(ring(looks('<input class="input is-focus-visible">'))).toEqual(button);
});

test("the basic styles come first, so that a part can change them", () => {
  expect(looks('<div class="field field--wrong"></div>').gap).toBe("0px");
});
