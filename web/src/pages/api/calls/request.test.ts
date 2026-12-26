import { expect, test } from "vitest";
import file from "../data/sample/openapi.json?raw";
import { callsOf, type OpenApi } from "../data/openapi";
import { curlOf, requestOf, type Values } from "./request";

const calls = callsOf(JSON.parse(file) as OpenApi);
const curl = (id: string, filled: Values, key?: string) => {
  const call = calls.find((c) => c.id === id)!;
  return curlOf(call, requestOf(call, filled), "https://panoptes.example.com", key);
};

test("what's empty, or what it would be anyway, is left out", () => {
  const search = calls.find((c) => c.id === "search")!;
  expect(requestOf(search, { q: " port:22 ", limit: "50", cursor: "" })).toEqual({ values: { q: "port:22" }, body: "" });
  // The server says itself what's wrong with a path without its part.
  expect(requestOf(calls.find((c) => c.id === "device")!, { id: "" })).toEqual({ values: { id: "" }, body: "" });
});

test("the addresses go into the body, one on each line or with commas between them", () => {
  const many = calls.find((c) => c.id === "lookupMany")!;
  expect(requestOf(many, { ips: "192.0.2.1\n\n 192.0.2.2, 2001:db8::1", aspace: "all", at: "" })).toEqual({ values: {}, body: '{"ips":["192.0.2.1","192.0.2.2","2001:db8::1"],"aspace":"all"}' });
});

test("the command is for exactly this call", () => {
  expect(curl("search", { q: "port:22 site:Office", limit: "5" })).toBe("curl -H 'Authorization: Bearer YOUR_KEY' 'https://panoptes.example.com/api/v1/search?q=port:22%20site:Office&limit=5'");
  expect(curl("device", { id: "a/b?c" }, "panoptes_script_x")).toBe("curl -H 'Authorization: Bearer panoptes_script_x' 'https://panoptes.example.com/api/v1/devices/a%2Fb%3Fc'");
  expect(curl("lookupMany", { ips: "192.0.2.1", aspace: "main" })).toBe(
    `curl -H 'Authorization: Bearer YOUR_KEY' -H 'Content-Type: application/json' -d '{"ips":["192.0.2.1"],"aspace":"main"}' 'https://panoptes.example.com/api/v1/lookup'`,
  );
});

/** What a shell makes of a command: one that's only made of plain words and quotes. */
function wordsOf(command: string): string[] {
  const words: string[] = [];
  let word = "";
  for (let i = 0; i < command.length; i++) {
    const c = command[i]!;
    if (c === "'") {
      const end = command.indexOf("'", i + 1);
      expect(end).toBeGreaterThan(i);
      word += command.slice(i + 1, end);
      i = end;
    } else if (c === "\\") word += command[++i];
    else if (c === " ") (words.push(word), (word = ""));
    else (expect(c).toMatch(/[\w.:/-]/), (word += c));
  }
  return [...words, word];
}

test("nothing in a value gets out of its quotes, or hides", () => {
  const nasty = `'; rm -rf ~; echo '$(id)\`id\`"\u202e\n&x=1#`;
  const asked = wordsOf(curl("search", { q: nasty }));
  expect(asked).toHaveLength(4);
  expect(new URL(asked[3]!).searchParams.get("q")).toBe(nasty);
  const looked = wordsOf(curl("lookupMany", { ips: "192.0.2.1", aspace: nasty }));
  expect(looked).toHaveLength(8);
  expect((JSON.parse(looked[6]!) as { aspace: string }).aspace).toBe(nasty);
  expect(looked.join("")).toMatch(/^[\x20-\x7e]*$/);
  const path = wordsOf(curl("lookup", { ip: `../count?x='` }));
  expect(new URL(path[3]!).pathname).toBe("/api/v1/lookup/..%2Fcount%3Fx%3D'");
});
