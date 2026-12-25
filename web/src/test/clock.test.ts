import { expect, test, vi } from "vitest";
import { start } from "./clock";

test("the tests don't depend on the time of day at which they run", () => {
  const began = new Date().setHours(...start, 0, 0);
  // They can take a while to get here.
  expect(Date.now()).toBeGreaterThanOrEqual(began);
  expect(Date.now() - began).toBeLessThan(5 * 60_000);
  expect(new Date()).toBeInstanceOf(Date);
  expect(structuredClone(new Date(0))).toEqual(new Date(0));
});

test("a test can set another time", () => {
  const later = vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
  expect([Date.now(), new Date().getTime()]).toEqual([1_800_000_000_000, 1_800_000_000_000]);
  later.mockRestore();
  expect(Date.now()).toBeGreaterThanOrEqual(new Date().setHours(...start, 0, 0));
  vi.useFakeTimers({ now: 1_700_000_000_000 });
  expect([Date.now(), new Date().getTime()]).toEqual([1_700_000_000_000, 1_700_000_000_000]);
  vi.useRealTimers();
});
