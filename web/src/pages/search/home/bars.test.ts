import { expect, test } from "vitest";
import { forEachSeed } from "../../../test/random";
import type { Mark, Part, RangeOccupancy } from "../data/occupancy";
import { partOf, placeOf } from "../data/occupancy";
import { barAt, heightOf, inWords, labels, nameHeight, nearest, step, widthOf } from "./bars";

const part = (more: Partial<Part> = {}): Part => ({ inUse: 0, isNew: 0, wrong: 0, gone: 0, openPorts: 0, ...more });
const mark = (at: number, name: string, wrong = false): Mark => ({ part: at, ip: `192.0.2.${at}`, device: { id: name, name }, wrong, isNew: !wrong });

test("a bar is as tall as an address has open ports, on one scale for every range", () => {
  const height = (more: Partial<Part>) => heightOf({ partPrefix: 32 }, part(more));
  expect([{}, { gone: 1 }, { inUse: 1 }, { inUse: 1, openPorts: 6 }, { inUse: 1, openPorts: 12 }, { inUse: 1, openPorts: 60 }].map(height)).toEqual([0, 10, 10, 33, 56, 56]);
  // In a large range, a bar is a network, and as tall as it's full.
  expect([1, 128, 256].map((inUse) => heightOf({ partPrefix: 24 }, part({ inUse, openPorts: 900 })))).toEqual([10, 33, 56]);
});

// 358 is what a phone of 390 pixels has, and 1020 a wide window.
test.each([16, 32, 64, 256].flatMap((addresses) => [288, 358, 358.4, 700, 1020].map((width) => [addresses, width] as const)))("of %i addresses, none is lost at %d pixels", (addresses, width) => {
  for (const one of [part({ inUse: 1 }), part({ gone: 1 }), part({ inUse: 1, isNew: 1 })]) {
    const range = { parts: Array.from({ length: addresses }, () => one) };
    const bars = range.parts.map((_, i) => barAt(range, i, width));
    const per = width / addresses;
    bars.forEach((bar, i) => {
      expect(Number.isInteger(bar.left) && Number.isInteger(bar.width)).toBe(true); // or some would be drawn as half of nothing
      expect(bar.width).toBeGreaterThanOrEqual(one.inUse > one.isNew ? 1 : 3);
      expect(bar.width).toBeLessThanOrEqual(12);
      expect(bar.left).toBeGreaterThanOrEqual(0);
      expect(bar.left + bar.width).toBeLessThanOrEqual(width);
      // It's where the address is, so that the pointer finds it there.
      expect(Math.abs(bar.left + bar.width / 2 - (i + 0.5) * per)).toBeLessThanOrEqual(3);
      if (i > 0 && one.inUse > one.isNew) expect(bar.left).toBeGreaterThanOrEqual(bars[i - 1]!.left + bars[i - 1]!.width);
    });
  }
});

test("what nobody watches is wide enough to be seen as hollow", () => {
  const parts = Array.from({ length: 256 }, () => part({ inUse: 1 }));
  const notWatched = { watchers: [{ who: { id: "e", name: "eye-lab" }, offline: true }] };
  expect([360, 700, 1020].map((width) => barAt({ parts, notWatched }, 100, width).width)).toEqual([3, 3, 3]);
  expect(barAt({ parts }, 100, 360).width).toBe(1);
});

test("the pointer and the arrow keys go from device to device", () => {
  const parts = [part(), part({ inUse: 1 }), part(), part(), part({ gone: 1 }), part()];
  expect([0, 1, 2, 3, 5].map((at) => nearest(parts, at))).toEqual([1, 1, 1, 4, 4]);
  expect([step(parts, 1, 1), step(parts, 4, 1), step(parts, 4, -1), step(parts, 1, -1)]).toEqual([4, 4, 1, 1]);
  expect(nearest([part(), part()], 0)).toBeUndefined();
});

/** A range with bars as tall as somebody wants them. */
const range = (marks: Mark[], ports: Record<number, number> = {}) => ({
  partPrefix: 32,
  marks,
  parts: Array.from({ length: 256 }, (_, i) => part(i in ports || marks.some((m) => m.part === i) ? { inUse: 1, openPorts: ports[i] ?? 0, isNew: Number(marks.some((m) => m.part === i)) } : {})),
});

test("neighbors share a name, and the worst one gives it", () => {
  const some = labels(range([mark(171, "nvr-1", true), mark(20, "files-old", true), mark(170, "guest-phone"), mark(173, "guest-watch")]), 1000);
  expect(some.map(({ text, from, to }) => [text, from, to])).toEqual([["files-old", 20, 20], ["nvr-1 and 2 more", 170, 173]]);
  expect(labels(range([mark(3, "")]), 1000)[0]!.text).toBe("192.0.2.3");
});

test("a name stands right above the bars that it's over, and a second one on top of it", () => {
  const over = (marks: Mark[], ports?: Record<number, number>) => labels(range(marks, ports), 1024).map((l) => [l.text, l.bottom]);
  // An address without an open port is 10 pixels high, and the tallest one 56.
  expect(over([mark(100, "tank")])).toEqual([["tank", 16]]);
  expect(over([mark(100, "tank")], { 100: 12 })).toEqual([["tank", 62]]);
  // The neighbor's bar would be in the way, although it has no name.
  expect(over([mark(100, "tank")], { 103: 12 })).toEqual([["tank", 62]]);
  expect(over([mark(100, "tank")], { 110: 12 })).toEqual([["tank", 16]]);
  expect(over([mark(100, "tank"), mark(105, "nas")])).toEqual([["tank", 16], ["nas", 30]]);
  // There's no third one.
  expect(over([mark(100, "warehouse-a"), mark(104, "warehouse-b"), mark(108, "warehouse-c")])).toEqual([["warehouse-a", 16], ["warehouse-b and 1 more", 30]]);
});

test("names never touch each other or a bar, or leave the strip", () => {
  forEachSeed(({ below }) => {
    const marks = Array.from({ length: below(13) }, (_, i) => mark(below(256), "n".repeat(1 + below(30)) + i, below(2) > 0));
    const width = 200 + below(1200);
    const some = range(marks, Object.fromEntries(Array.from({ length: below(80) }, () => [below(256), below(20)])));
    const all = labels(some, width);
    // Whoever has no room of their own is a part of the group to the left.
    const counted = all.reduce((n, l) => n + 1 + Number(/ and (\d+) more$/.exec(l.text)?.[1] ?? 0), 0);
    expect(counted).toBe(marks.length);
    for (const [i, { text, left, bottom }] of all.entries()) {
      const right = left + widthOf(text);
      expect(left >= 0 && right <= width).toBe(true);
      const under = some.parts.filter((_, p) => ((p + 1) * width) / 256 > left && (p * width) / 256 < right).map((p) => heightOf(some, p));
      expect(Math.max(0, ...under)).toBeLessThan(bottom);
      for (const other of all.slice(0, i)) {
        const apart = other.left >= right || left >= other.left + widthOf(other.text) || other.bottom >= bottom + nameHeight || bottom >= other.bottom + nameHeight;
        expect(apart).toBe(true);
      }
    }
  });
});

test("a range in words, and a place in it as a query has it", () => {
  const some = { cidr: "198.51.100.0/24", partPrefix: 32, inUse: 41, isNew: 2, wrong: 0, gone: 5, parts: Array(256).fill(part()) } as unknown as RangeOccupancy;
  expect(inWords(some)).toBe("41 of 254 in use, 2 new in 24 hours, 5 not seen lately");
  expect(inWords({ ...some, cidr: "2001:db8::/64", isNew: 0, gone: 0 })).toBe("41 in use");
  expect([partOf(some, 0), partOf(some, 255), placeOf(some, "198.51.100.7"), placeOf(some, "198.51.101.7"), placeOf(some, "2001:db8::1")]).toEqual(["198.51.100.0", "198.51.100.255", 7, -1, -1]);
  const large = { cidr: "10.0.0.0/20", partPrefix: 24, parts: Array(16).fill(part()) };
  expect([partOf(large, 15), placeOf(large, "10.0.15.9"), placeOf(large, "10.0.16.0"), placeOf(large, "9.255.255.255")]).toEqual(["10.0.15.0/24", 15, -1, -1]);
});
