import { expect, test } from "vitest";
import { filters } from "../data/sample/filters";
import { devicesOf, kindName, nameFor, spellings, typeCalled } from "./names";

const [source] = Object.values(import.meta.glob<string>("../../../../../internal/classify/spellings.go", { query: "?raw", import: "default", eager: true }));

test("every type that the server has is called something that people say", () => {
  const types = filters.find((f) => f.name === "device.type")!.values;
  expect(types.length).toBeGreaterThan(20);
  for (const type of types) {
    expect([type, devicesOf(type, 2)]).not.toEqual([type, undefined]);
    expect(kindName(type)).not.toMatch(/-misc|-device|WAP|PBX|PDA|webcam/);
  }
  expect(new Set(types.map(kindName)).size).toBe(types.length); // or two rows of a list would look the same
});

test("the words for the types are the server's", () => {
  const server = [...source!.matchAll(/^\t"([^"]+)":\s+\{(.+)\},$/gm)].map(([, type, words]) => ({ type: type!, words: [...words!.matchAll(/"([^"]+)"/g)].map(([, word]) => word) }));
  const types = filters.find((f) => f.name === "device.type")!.values;
  expect(server.map(({ type }) => type).sort()).toEqual([...types].sort());
  for (const { type, words } of server) expect(spellings("device.type", type)).toEqual([type, ...words]);
});

test("a type is found by any word for it, and by several of what that's a word for", () => {
  expect(["WEBCAM", " Camera", "cameras", "ups", "Battery Backups", "NAS", "access point", "switches"].map(typeCalled)).toEqual(["webcam", "webcam", "webcam", "power-device", "power-device", "storage-misc", "WAP", "switch"]);
  expect(["", "camra", "server", "proxy", "access"].map(typeCalled)).toEqual([undefined, undefined, undefined, undefined, undefined]);
});

test("one, several, and one that this page doesn't know", () => {
  expect([1, 4].map((n) => devicesOf("storage-misc", n))).toEqual(["storage device", "storage devices"]);
  expect([1, 4].map((n) => devicesOf("WAP", n))).toEqual(["access point", "access points"]);
  expect([kindName("robot"), devicesOf("robot", 2)]).toEqual(["robot", undefined]);
  // Only types have other names. A tag that's called like one is what somebody typed.
  expect([nameFor("device.type", "webcam"), nameFor("tag", "webcam")]).toEqual(["camera", "webcam"]);
});

test("the filters don't say of any device that it's here for sure, and what they say fits beside the number", () => {
  const all = ["active", "stale", "provisional"].map((status) => nameFor("status", status));
  expect(all).toEqual(["here, as far as known", "not seen lately", "known only by address"]);
  // The column of the filters has room for about that many letters.
  expect(Math.max(...all.map((name) => name.length))).toBeLessThanOrEqual(22);
});
