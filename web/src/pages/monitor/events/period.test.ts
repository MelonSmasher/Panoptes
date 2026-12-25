import { describe, expect, test } from "vitest";
import { limitsOf, nameOf, periods, stepAt, stepsOf } from "./period";

// Wednesday, in whichever time zone the tests run.
const now = new Date(2026, 5, 17, 14, 38, 20);
const last = (period: string, at = now) => {
  const steps = stepsOf(period, at);
  return stepAt(steps, at);
};

test("each period ends with the step that it is now", () => {
  for (const { value } of periods) {
    const steps = stepsOf(value, now);
    if (value === "yesterday") expect(last(value)).toBe(-1);
    else if (value === "") expect(last(value)).toBe(14);
    else expect([value, last(value)]).toEqual([value, steps.count - 1]);
    expect(steps.count).toBeLessThanOrEqual(100);
  }
});

test("a rolling period is at least as long as its name says", () => {
  const long = { "1h": 1, "24h": 24, "7d": 6 * 24, "30d": 29 * 24 };
  for (const [period, hours] of Object.entries(long)) expect((now.getTime() - stepsOf(period, now).from.getTime()) / 3_600_000).toBeGreaterThanOrEqual(hours);
});

test("steps are called by the hour, the minute or the day that they start with", () => {
  const name = (period: string, step: number) => nameOf(stepsOf(period, now), step);
  expect([name("", 0), name("", 15), name("24h", 24), name("1h", 12), name("7d", 6), name("30d", 29)]).toEqual(["12 AM", "3 PM", "2 PM", "2:35 PM", "Wed", "Jun 17"]);
});

test("the list has everything if nothing is chosen, and otherwise what's counted", () => {
  expect(limitsOf("", now)).toEqual({});
  expect(limitsOf("no such period", now)).toEqual({});
  expect(limitsOf("7d", now)).toEqual({ from: stepsOf("7d", now).from });
  expect(limitsOf("yesterday", now)).toEqual({ from: new Date(2026, 5, 16), until: new Date(2026, 5, 17) });
});

describe("when the clocks change", () => {
  // The tests run in whatever zone the machine is in, so this looks for a day that isn't 24 hours long.
  const days = Array.from({ length: 366 }, (_, i) => new Date(2026, 0, 1 + i, 13));
  test("a day has as many hours as it has", () => {
    for (const day of days) {
      const { from, count } = stepsOf("", day);
      const next = new Date(day.getFullYear(), day.getMonth(), day.getDate() + 1);
      expect(from.getTime() + count * 3_600_000).toBe(next.getTime());
      expect(stepAt(stepsOf("yesterday", next), day)).toBeGreaterThan(-1);
    }
  });
  test("a week still has the names of its days", () => {
    for (const day of days) {
      const steps = stepsOf("7d", day);
      expect(new Set(Array.from({ length: 7 }, (_, i) => nameOf(steps, i))).size).toBe(7);
    }
  });
});
