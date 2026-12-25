import { expect, test } from "vitest";
import { nameOf, stretchOf, ticks } from "./values";

/** Stretches of time, each up to where the next one starts. The last one is where they end. */
const rows = (...ends: (string | undefined)[]) => ends.slice(0, -1).map((value, i) => ({ value: value!, until: ends[i + 1] }));

test.each([
  [0, [0]],
  [1, [0, 1]],
  [3, [0, 1, 2, 3]],
  [17, [0, 5, 10, 15, 20]],
  [40, [0, 10, 20, 30, 40]],
  [1234, [0, 500, 1000, 1500]],
])("an axis up to %i", (most, want) => expect(ticks(most)).toEqual(want));

test("an axis has few, round numbers, and reaches the highest one", () => {
  for (let most = 1; most < 5000; most++) {
    const axis = ticks(most);
    expect(axis.length).toBeLessThanOrEqual(6);
    expect(axis.at(-1)).toBeGreaterThanOrEqual(most);
    expect(axis.every((n) => Number.isInteger(n))).toBe(true);
  }
});

test("a time is called by what sets it apart from the next one", () => {
  expect(nameOf(rows("2026-03-01T06:00:00Z", "2026-03-01T06:15:00Z", undefined), 0, true)).toBe("Mar 1, 6:00 AM");
  expect(nameOf(rows("2026-03-01T06:00:00Z", "2026-03-01T12:00:00Z", undefined), 0, true)).toBe("Mar 1, 6 AM");
  expect(nameOf(rows("2026-03-01T00:00:00Z", "2026-03-08T00:00:00Z", undefined), 1, true)).toBe("Mar 8");
  expect(nameOf(rows("2026-03-01T00:00:00Z", "2026-03-31T00:00:00Z", undefined), 0, true)).toBe("Mar 2026");
  expect(nameOf(rows("2025-01-01T00:00:00Z", "2026-01-01T00:00:00Z", undefined), 0, true)).toBe("2025");
  expect(nameOf(rows("not a time", undefined), 0, true)).toBe("not a time");
  expect(nameOf(rows("a\u202eb", undefined), 0, false)).toBe("a\\u202eb");
});

test("a stretch of time goes on to its end", () => {
  expect(rows("2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z", undefined).map(stretchOf)).toEqual(["Mar 1, 2026", "From Mar 2, 2026"]);
  expect(rows("2026-03-01T00:00:00Z", "2026-03-08T00:00:00Z", undefined).map(stretchOf)).toEqual(["Mar 1, 2026 to Mar 8, 2026", "From Mar 8, 2026"]);
});

test("one without a start or an end says so, and doesn't change what the others are called", () => {
  const all = rows("", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z", "");
  expect(all.map((_, i) => nameOf(all, i, true))).toEqual(["Before 2026", "2026", "2027", "From 2028"]);
  expect(all.map(stretchOf)).toEqual(["Before Jan 1, 2026", "Jan 1, 2026 to Jan 1, 2027", "Jan 1, 2027 to Jan 1, 2028", "From Jan 1, 2028"]);
  // Even if there's nothing else.
  const both = rows("", "2026-01-01T06:00:00Z", "");
  expect(both.map((_, i) => nameOf(both, i, true))).toEqual(["Before Jan 1, 2026, 6:00 AM", "From Jan 1, 2026, 6:00 AM"]);
  expect(both.map(stretchOf)).toEqual(["Before Jan 1, 2026, 6:00 AM", "From Jan 1, 2026, 6:00 AM"]);
});
