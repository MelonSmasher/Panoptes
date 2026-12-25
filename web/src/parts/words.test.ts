import { expect, test } from "vitest";
import { bytes, capital, counted, duration, every, speed } from "./words";

test.each([
  [0, "never"],
  [1, "every minute"],
  [5, "every 5 minutes"],
  [60, "every hour"],
  [90, "every 90 minutes"],
  [360, "every 6 hours"],
  [1440, "every day"],
  [2880, "every 2 days"],
])("%i minutes is %s", (minutes, text) => expect(every(minutes)).toBe(text));

test.each([
  [0.4, "1 second"],
  [45, "45 seconds"],
  [1020, "17 minutes"],
  [7200, "2 hours"],
  [200_000, "2 days"],
])("%d seconds is %s", (seconds, text) => expect(duration(seconds)).toBe(text));

test("sizes, counts and capitals", () => {
  expect(bytes(1_300_000)).toBe("1.3 MB");
  expect(bytes(536_870_912)).toBe("537 MB");
  expect([counted(1, "range"), counted(1200, "range")]).toEqual(["1 range", "1,200 ranges"]);
  expect([capital("reverse DNS"), capital("mDNS")]).toEqual(["Reverse DNS", "mDNS"]);
});

test("speeds", () => {
  expect([1e10, 2.5e9, 1e8, 9600, 0].map(speed)).toEqual(["10 Gbit/s", "2.5 Gbit/s", "100 Mbit/s", "9.6 kbit/s", "0 bit/s"]);
});
