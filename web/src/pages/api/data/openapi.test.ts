import { expect, test } from "vitest";
import { createSampleApi } from "../../search/data/sample";
import { callsOf, type OpenApi } from "./openapi";
import { createSamplePrograms } from "./sample";
import raw from "./sample/openapi.json?raw";
import type { ProgramCall } from "./types";

const file = JSON.parse(raw) as OpenApi;
const calls = callsOf(file);
const call = (id: string): ProgramCall => calls.find((c) => c.id === id)!;

test("each call has its address, what it takes, and which key it needs", () => {
  expect(calls.map(({ method, path, key }) => `${method} ${path} ${key}`)).toEqual([
    "GET /api/v1/search search",
    "GET /api/v1/count search",
    "GET /api/v1/devices/{id} search",
    "GET /api/v1/search/export search",
    "GET /api/v1/lookup/{ip} lookup",
    "POST /api/v1/lookup lookup",
  ]);
  expect(call("search").params.map(({ name, how, place, example, otherwise }) => [name, how, place, example, otherwise])).toEqual([
    ["q", "search", "query", "port:22", ""],
    ["limit", "number", "query", "5", "50"],
    ["cursor", "text", "query", "", ""],
  ]);
  expect(call("lookup").params.map((p) => p.name)).toEqual(["ip", "aspace", "at"]); // and no header
  expect(call("export").params.slice(1).map(({ how, options }) => [how, options])).toEqual([["one", ["device", "service"]], ["one", ["0", "1"]], ["one", ["0", "1"]]]);
  expect(call("lookupMany").params.map(({ name, how, place, required }) => [name, how, place, required])).toEqual([["ips", "lines", "body", true], ["aspace", "text", "body", false], ["at", "text", "body", false]]);
});

test("the fields go all the way down, in words", () => {
  const fields = new Map(call("search").fields.map((f) => [f.path, f]));
  expect(fields.get("devices")!.type).toBe("list of objects");
  expect(fields.get("devices[].site.name")).toMatchObject({ type: "text", optional: false });
  expect(fields.get("devices[].services[].address_space.id")).toBeTruthy();
  expect(fields.get("devices[].last_seen")).toMatchObject({ type: "time", optional: true });
  expect(fields.get("devices[].macs")!.type).toBe("list of texts");
  expect([...fields.values()].filter((f) => f.about === "")).toEqual([]);
});

test("each way to go wrong has its code, or says what it is", () => {
  expect(call("search").problems.filter((p) => p.status === 401).map((p) => p.code)).toEqual(["no_key", "key_asleep"]);
  expect(call("lookup").problems.map((p) => p.status)).toEqual([400, 401, 403, 404, 413, 429, 500, 503]);
  expect(call("lookup").problems.every((p) => p.code === undefined && p.about !== "" && !p.about.endsWith("."))).toBe(true);
});

interface Schema {
  $ref?: string;
  type?: string;
  anyOf?: Schema[];
  items?: Schema;
  properties?: Record<string, Schema>;
  required?: string[];
}

/** Where a made-up answer isn't like the file says. Types are checked on the server's side, for the real ones. */
function unlike(value: unknown, schema: Schema, at = ""): string[] {
  const is = schema.$ref ? (file.components.schemas[schema.$ref.split("/").at(-1)!] as Schema) : schema;
  if (is.anyOf) return value === null ? [] : unlike(value, is.anyOf[0]!, at);
  if (is.items) return Array.isArray(value) ? value.flatMap((v, i) => unlike(v, is.items!, `${at}[${i}]`)) : [`${at} is no list`];
  if (!is.properties) return typeof value === "object" ? [`${at} has parts`] : [];
  const has = Object.keys(value as object);
  return [
    ...has.filter((name) => !is.properties![name]).map((name) => `${at}.${name} isn't in the file`),
    ...(is.required ?? []).filter((name) => !has.includes(name)).map((name) => `${at}.${name} is missing`),
    ...has.flatMap((name) => (is.properties![name] ? unlike((value as Record<string, unknown>)[name], is.properties![name], `${at}.${name}`) : [])),
  ];
}

test("each call has an example of its answer", () => {
  for (const { id, example, fields } of calls) {
    expect([id, example.json]).toEqual([id, fields.length > 0]);
    if (example.json) expect(JSON.parse(example.body)).toHaveProperty("schema_version", 1);
    else expect(example.body.split("\n")[2]).toMatch(/^end,1,1,/);
  }
});

test("the sample answers like the server", async () => {
  const search = createSampleApi();
  const api = createSamplePrograms(search);
  const [hit] = (await search.search({ query: "port:22", page: 1, pageSize: 1, facets: [] })).hits;
  const ip = hit!.addresses[0]!.ip;
  const tries: [id: string, values: Record<string, string>, body: string, status: number][] = [
    ["search", { q: "port:22", limit: "5" }, "", 200],
    ["search", { q: "colour:red" }, "", 400],
    ["search", { limit: "1000" }, "", 400],
    ["count", {}, "", 200],
    ["device", { id: hit!.id }, "", 200],
    ["device", { id: "nobody" }, "", 404],
    ["lookup", { ip }, "", 200],
    ["lookup", { ip: "192.0.2.254" }, "", 404],
    ["lookup", { ip: "nas" }, "", 400],
    ["lookupMany", {}, JSON.stringify({ ips: [ip, "192.0.2.254"] }), 200],
    ["lookupMany", {}, "{}", 400],
  ];
  for (const [id, values, body, status] of tries) {
    const answer = await api.tryCall({ id, values, body, sees: ["services", "vulnerabilities", "notes"] });
    expect([id, answer.status]).toEqual([id, status]);
    const { path, method } = call(id);
    const schema = file.paths[path]![method.toLowerCase()]!.responses[status]!.content!["application/json"]!.schema;
    expect(unlike(JSON.parse(answer.body), schema as Schema, id)).toEqual([]);
  }
  for (const per of ["device", "service"]) {
    const answer = await api.tryCall({ id: "export", values: { q: "port:22", per, end: "1" }, body: "", sees: [] });
    const [first, ...rows] = answer.body.trimEnd().split("\n");
    expect(first!.split(",")).toEqual(call("export").columns!.of.find((c) => c.value === per)!.names);
    expect(rows.length).toBeGreaterThan(1);
    expect(rows.at(-1)).toMatch(new RegExp(`^end,${rows.length - 1},`));
  }
});
