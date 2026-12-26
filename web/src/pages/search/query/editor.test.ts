import { CompletionContext } from "@codemirror/autocomplete";
import { EditorState } from "@codemirror/state";
import { expect, test, vi } from "vitest";
import { filters } from "../data/sample/filters";
import { completions, openEditor, queryEditor, setFilters, type ValueSource } from "./editor";

const vendors = async () => ["Osprey Vision", "Corvid Systems", "nas\u202egnp"];

async function suggest(query: string, { valuesOf = vendors, explicit = false }: { valuesOf?: ValueSource; explicit?: boolean } = {}) {
  const options = { hint: "", label: "Search query", onChange() {}, onSubmit() {}, valuesOf };
  const empty = EditorState.create({ doc: query, extensions: queryEditor(options) });
  const state = empty.update({ effects: setFilters.of(filters) }).state;
  const found = await completions(valuesOf)(new CompletionContext(state, query.length, explicit));
  return found?.options.map((o) => o.displayLabel ?? o.label);
}

test("suggests filters by the start of their name, or of its last part", async () => {
  expect(await suggest("ven")).toEqual(["vendor:", "vendor.probably:", "dhcp.vendor_class:"]);
  expect(await suggest("port:22 -mdns")).toEqual(["mdns.service:", "mdns.name:"]);
  expect(await suggest("name")).toEqual(["name:", "mdns.name:", "netbios.name:", "ssl.cipher.name:", "lldp.name:"]);
  expect(await suggest("zzz")).toBeUndefined();
});

test("waits to be asked before it suggests anything for nothing", async () => {
  expect(await suggest("port:22 ")).toBeUndefined();
  expect((await suggest("port:22 ", { explicit: true }))?.[0]).toBe("all:");
});

test("asks for people by what's been typed so far", async () => {
  const valuesOf = vi.fn(async (filter: string, typed: string) => ["EXAMPLE\\sam", "Sam's phone"].filter(() => filter === "person" && typed === "sa"));
  expect(await suggest("person:sa", { valuesOf })).toEqual(["Sam's phone", "EXAMPLE\\sam"]);
});

test("suggests a filter's own values without asking the server", async () => {
  const valuesOf = vi.fn(vendors);
  expect(await suggest("status:s", { valuesOf })).toEqual(["stale", "provisional"]);
  expect(await suggest("randomized:", { valuesOf })).toEqual(["true", "false"]);
  expect(valuesOf).not.toHaveBeenCalled();
});

test("suggests a type by the word that pages have for it", async () => {
  expect(await suggest("device.type:camera")).toEqual(["webcam"]);
  expect(await suggest("type:cam")).toEqual(["webcam"]);
  expect(await suggest("protocol:remo")).toEqual(["rdp"]);
  expect(await suggest("protocol:mail")).toEqual(["imap", "pop3", "smtp", "imap+ssl", "pop3+ssl", "smtp+ssl"]);
  expect(await suggest("protocol:https")).toEqual(["http+ssl"]);
  expect(await suggest('os:"red h')).toEqual(["red-hat"]);
  for (const typed of ["power equip", "power supp", "battery", "ups"]) expect([typed, await suggest(`device.type:"${typed}`)]).toEqual([typed, ["power-device"]]);
  expect(await suggest("device.type:phone")).toEqual(["PBX", "VoIP adapter", "telecom-misc", "VoIP phone"]);
});

test("suggests values that devices have, with those that start alike first", async () => {
  expect(await suggest("vendor:")).toEqual(["Osprey Vision", "Corvid Systems", "nas\\u202egnp"]);
  expect(await suggest('vendor:"corvid s')).toEqual(["Corvid Systems"]);
  expect(await suggest("vendor:vi")).toEqual(["Osprey Vision", "Corvid Systems"]);
});

test("doesn't suggest values for times, addresses or unknown filters", async () => {
  expect(await suggest("last_seen:")).toBeUndefined();
  expect(await suggest("ip:")).toBeUndefined();
  expect(await suggest("nope:")).toBeUndefined();
});

test("suggestions are right below the text, however large that is", () => {
  const host = document.createElement("div");
  document.body.append(host);
  const editor = openEditor(host, { query: "", selection: [0, 0], hint: "", label: "Search query", onChange() {}, onSubmit() {}, valuesOf: vendors });
  const rules = [...host.shadowRoot!.adoptedStyleSheets].flatMap((sheet) => [...sheet.cssRules]) as CSSStyleRule[];
  const gaps = rules.filter((r) => r.selectorText?.endsWith(".cm-tooltip-autocomplete")).map((r) => r.style.marginTop).filter(Boolean);
  expect(gaps).toEqual(["0.375rem"]); // in em, it would be of the letters that are as large as a headline
  editor.close();
});
