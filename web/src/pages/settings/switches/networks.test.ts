import { expect, test } from "vitest";
import type { Gear, GearInShort, ManagementNetwork } from "../data/types";
import { byDoing, doing, inOrder, inShort, namesOf, needsLook, once, overlap, placeOf, readNetworks, sorted } from "./networks";

test("networks can be pasted however they were written down", () => {
  expect(readNetworks("192.0.2.0/24, 198.51.100.0/24\n203.0.113.9/28;192.0.2.77/24\t 192.0.2.5", "more")).toEqual(["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/28", "192.0.2.0/24", "192.0.2.5/32"]);
  expect(readNetworks(" \n, ", "more")).toEqual([]);
  expect(() => readNetworks("192.0.2.0/24 office", "more")).toThrow('"office" isn\'t a network. Write it like 192.0.2.0/24.');
  for (const wrong of ["192.0.2.0/33", "192.0.2/24", "192.0.2.0/24/1", "192.0.2.256/32", "192.0.2.0/"]) expect(() => readNetworks(wrong, "more"), wrong).toThrow("isn't a network");
  expect(() => readNetworks("2001:db8::/32", "more")).toThrow("IPv6");
});

test("what's there twice, or was added before, is sorted out", () => {
  expect(sorted(["192.0.2.0/24", "192.0.2.0/24", "192.0.2.64/26"], [])).toEqual(["192.0.2.0/24"]);
  expect(sorted(["192.0.2.64/26", "192.0.2.0/24"], [])).toEqual(["192.0.2.0/24"]);
  expect(sorted(["192.0.2.64/26"], ["192.0.2.0/24"])).toEqual([]);
  expect(sorted(["192.0.2.0/24"], ["192.0.2.0/24"])).toEqual([]);
  // One that's around another one goes around it.
  expect(sorted(["192.0.2.0/24"], ["192.0.2.64/26"])).toEqual(["192.0.2.0/26", "192.0.2.128/25"]);
  expect(sorted(["255.255.255.0/24", "0.0.0.0/30"], [])).toEqual(["0.0.0.0/30", "255.255.255.0/24"]);
});

const gear = (state: Gear["state"], more: Partial<Gear> = {}) => ({ state, key: "", marks: ["lldp"], needsPerson: ["refused", "unreachable", "unclear", "waits"].includes(state) && !more.scheduled, ...more }) as Gear;

test("a network says in a few words how its gear does", () => {
  expect(inShort([])).toBe("Nothing found yet");
  expect(inShort([gear("read"), gear("read"), gear("refused"), gear("unreachable"), gear("trying")])).toBe("2 are read, 2 need a look, 1 is being looked at");
  // Somebody has decided about these, so nobody has to look at them.
  expect(inShort([gear("read"), gear("left"), gear("away"), gear("alone", { key: "k" })])).toBe("1 is read");
  expect(doing(gear("waits", { group: "maybe" }))).toBe("maybe");
  expect(doing(gear("waits", { group: "sure", scheduled: true }))).toBe("looking");
  // A computer that's only there isn't gear that doesn't answer.
  expect(doing(gear("unreachable", { marks: ["in_network"] }))).toBe("maybe");
  expect(doing(gear("read", { marks: ["in_network"] }))).toBe("read");
  const v2c = { address: "192.0.2.1", mac: "", logins: [], routed: false, forAddress: false, answersV3: false, cannot: "", help: "" };
  expect(doing(gear("unreachable", { v2c, scheduled: true }))).toBe("looking");
  expect(doing(gear("unreachable", { v2c, triedAt: new Date() }))).toBe("silent");
});

test("names and places", () => {
  expect(namesOf(["a"])).toBe("a");
  expect(namesOf(["a", "b", "c"])).toBe("a, b, and c");
  expect(namesOf(["a", "b", "c", "d"])).toBe("a, b and 2 others");
  expect(placeOf("192.0.2.0/24", "192.0.2.128")).toBe(0.5);
  expect(placeOf("192.0.2.0/24", "198.51.100.1")).toBeUndefined();
});

test("only scheduled reads count as underway, and deliberate exclusions aren't an empty network", () => {
  expect(doing(gear("waits", { group: "sure" }))).toBe("waiting");
  // The server says that nobody has to do anything: it hasn't been asked yet, or it's tried again in a few minutes.
  expect(doing(gear("waits", { group: "sure", needsPerson: false }))).toBe("looking");
  expect(doing(gear("unreachable", { needsPerson: false, nextTry: new Date(Date.now() + 5 * 60_000) }))).toBe("looking");
  // It hasn't answered twice, and is asked once a week.
  expect(needsLook(gear("unreachable", { needsPerson: true, nextTry: new Date(Date.now() + 6 * 86_400_000) }))).toBe(true);
  expect(inShort([gear("left"), gear("away")])).toBe("1 left out, 1 out of service");
});

test("access points that a controller manages don't need a look, however many there are", () => {
  const managed = Array.from({ length: 400 }, () => gear("known"));
  expect(managed.some(needsLook)).toBe(false);
  expect(inShort([gear("read"), ...managed])).toBe("1 is read");
  expect(inShort(managed)).toBe("400 known, and not read");
  expect(byDoing([gear("read"), ...managed]).map(({ what }) => what)).toEqual(["known", "read"]);
  // Their network doesn't come before one where something is wrong, nor before one that was there first.
  const network = (id: string, all: Gear[]) => ({ one: { id } as ManagementNetwork, list: { all, more: 0, isPaused: false } satisfies GearInShort });
  expect(inOrder([network("fine", [gear("read")]), network("managed", managed), network("wrong", [gear("refused")])]).map(({ one }) => one.id)).toEqual(["wrong", "fine", "managed"]);
});

test("a router that's in many networks counts once", () => {
  const router = gear("refused", { record: { id: "r1", name: "core" } });
  expect(once([router, { ...router }, gear("refused"), gear("refused")])).toHaveLength(3);
});

test("networks have an address in common, or not", () => {
  expect(overlap("192.0.2.0/24", "192.0.2.64/26")).toBe(true);
  expect(overlap("192.0.2.64/26", "192.0.2.0/24")).toBe(true);
  expect(overlap("192.0.2.0/25", "192.0.2.128/25")).toBe(false);
});
