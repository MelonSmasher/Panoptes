import { expect, test } from "vitest";
import { ago } from "./Ago";

const now = Date.parse("2026-03-01T12:00:00Z");

test.each([
  [0, "just now"],
  [-59, "just now"],
  [60, "in 1 minute"],
  [-3600, "1 hour ago"],
  [-90 * 60, "1 hour ago"],
  [30, "just now"], // a clock that's a little ahead
  [2 * 86_400, "in 2 days"],
  [-400 * 86_400, "1 year ago"],
])("%d seconds from now is %j", (seconds, words) => {
  expect(ago(new Date(now + seconds * 1000), now)).toBe(words);
});
