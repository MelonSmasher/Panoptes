import { expect, test } from "vitest";
import { filters } from "../data/sample/filters";
import { devicesOf, kindName, nameBeside, nameFor } from "./names";

test("every type that the server has is called something that people say", () => {
  const types = filters.find((f) => f.name === "device.type")!.values;
  expect(types.length).toBeGreaterThan(20);
  for (const type of types) {
    expect([type, devicesOf(type, 2)]).not.toEqual([type, undefined]);
    expect(kindName(type)).not.toMatch(/-misc|-device|WAP|PBX|PDA|webcam/);
  }
  expect(new Set(types.map(kindName)).size).toBe(types.length); // or two rows of a list would look the same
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

test("a VLAN's name isn't there beside its number if it's only that number again", () => {
  expect(["VLAN0102", "vlan 102", "Vlan102", "VLAN-102"].map((name) => nameBeside(102, name))).toEqual(["", "", "", ""]);
  expect(["VLAN0103", "VLAN102 guests", "clients", ""].map((name) => nameBeside(102, name))).toEqual(["VLAN0103", "VLAN102 guests", "clients", ""]);
});
