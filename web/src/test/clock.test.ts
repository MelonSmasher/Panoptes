import { expect, test, vi } from "vitest";
import { start } from "./clock";

test("the tests don't depend on when they run, or on how long they take", async () => {
  expect([Date.now(), new Date().getTime()]).toEqual([start, start]);
  await new Promise((later) => setTimeout(later, 20));
  expect([Date.now(), new Date().getTime()]).toEqual([start, start]);
  expect(new Date()).toBeInstanceOf(Date);
  expect(structuredClone(new Date(0))).toEqual(new Date(0));
});

test("a test can set another time", () => {
  const later = vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
  expect([Date.now(), new Date().getTime()]).toEqual([1_800_000_000_000, 1_800_000_000_000]);
  later.mockRestore();
  expect(Date.now()).toBe(start);
  vi.useFakeTimers({ now: 1_700_000_000_000 });
  expect([Date.now(), new Date().getTime()]).toEqual([1_700_000_000_000, 1_700_000_000_000]);
  vi.useRealTimers();
  expect(Date.now()).toBe(start);
});
