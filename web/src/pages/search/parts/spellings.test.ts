import { expect, test } from "vitest";
import { filters } from "../data/sample/filters";
import { spellings, valuesCalled, valueWord } from "./spellings";

const sources = import.meta.glob<string>(["../../../../../internal/classify/{spellings,protocols}.go", "../../../../../internal/query/spellings.go"], { query: "?raw", import: "default", eager: true });

/** A table of words in one of the server's files, as the values and the words for each. */
function table(file: string, ...names: string[]): Record<string, string[]> {
  return Object.assign({}, ...names.map((name) => one(file, name)));
}

function one(file: string, name: string): Record<string, string[]> {
  const source = Object.entries(sources).find(([path]) => path.endsWith(file))![1];
  const rows = new RegExp(`^var ${name} = map\\[string\\]\\[\\]string\\{\\n([^]*?)^\\}`, "m").exec(source)![1]!;
  return Object.fromEntries([...rows.matchAll(/^\t"([^"]+)":\s+\{(.+)\},$/gm)].map(([, value, words]) => [value!, [...words!.matchAll(/"([^"]+)"/g)].map(([, word]) => word!)]));
}

test.each([
  ["device.type", "classify/spellings.go", ["spellings"]],
  ["protocol", "classify/protocols.go", ["protocols", "overTLS"]],
  ["status", "query/spellings.go", ["ofStatus"]],
  ["source", "query/spellings.go", ["ofSource"]],
])("the words for %s are the server's", (filter, file, names) => {
  const server = table(file, ...names);
  const { values } = filters.find((f) => f.name === filter)!;
  expect(Object.keys(server).sort()).toEqual([...values].sort());
  for (const value of values) expect(spellings(filter, value)).toEqual([value, ...server[value]!]);
});

test("a value is found by any word for it, and by several of what that's a word for", () => {
  const all = (filter: string, ...words: string[]) => words.map((word) => valuesCalled(filter, word)!.join());
  expect(all("device.type", "WEBCAM", " Camera", "cameras", "ups", "Battery Backups", "NAS", "access-point", "switches")).toEqual(["webcam", "webcam", "webcam", "power-device", "power-device", "storage-misc", "WAP", "switch"]);
  expect(all("protocol", "Remote Desktop", "remote-desktop", "Mail", "https", "TLS", "SQL Server")).toEqual(["rdp", "rdp", "imap,pop3,smtp", "http+ssl", "ssl", "mssql"]);
  expect(all("protocol", "web over tls", "Mail over TLS", "ssl", "sshs", "ldaps")).toEqual(["http+ssl", "imap+ssl,pop3+ssl,smtp+ssl", "ssl", "", ""]);
  expect(all("os", "red hat", "RHEL", "iOS", "Cisco IOS", "FRITZ!OS")).toEqual(["red-hat", "red-hat", "ios", "cisco-ios", "fritz-os"]);
  expect([...all("status", "Not seen lately", "here"), ...all("source", "Open"), ...all("reverse_proxy", "Nginx Proxy Manager")]).toEqual(["stale", "active", "active", "nginx-proxy-manager"]);
  expect([...all("device.type", "", "camra", "server", "proxy"), ...all("protocol", "ldap"), ...all("status", "retired")]).toEqual(["", "", "", "", "", ""]);
  // A tag that's called like a type is what somebody typed.
  expect(valuesCalled("tag", "camera")).toBeUndefined();
});

test("names a value in people's words only when the search takes that word", () => {
  expect([
    valueWord("device.type", "WAP"),
    valueWord("device.type", "webcam"),
    valueWord("device.type", "robot"),
    valueWord("protocol", "rdp"),
    valueWord("protocol", "http+ssl"),
    valueWord("os", "red-hat"),
    valueWord("status", "stale"),
    valueWord("source", "passive"),
    valueWord("reverse_proxy", "yes"),
    valueWord("reverse_proxy", "nginx-proxy-manager"),
    valueWord("virtual", "yes"),
  ]).toEqual([
    "access point",
    "camera",
    "robot",
    "Remote Desktop",
    "Web over TLS",
    "Red Hat Enterprise Linux",
    "not seen lately",
    "announced",
    "yes",
    "Nginx Proxy Manager",
    "yes",
  ]);
});
