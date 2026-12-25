import { expect, test } from "vitest";
import { forField, timeIn } from "./when";

const now = new Date(2026, 11, 23, 15);
const local = (...parts: [number, number, number, number, number, number?]) => new Date(...parts);
const utc = (...parts: [number, number, number, number, number, number?]) => new Date(Date.UTC(...parts));

test.each([
  ["2026-12-23 14:05", local(2026, 11, 23, 14, 5)],
  ["2026-12-23 14:05:12", local(2026, 11, 23, 14, 5, 12)],
  ["2026-12-23T14:05:12Z", utc(2026, 11, 23, 14, 5, 12)],
  ["2026-12-23T14:05:12.345+01:00", utc(2026, 11, 23, 13, 5, 12)],
  ["1,2026/12/23 14:05:12,007,TRAFFIC,end,192.0.2.7", local(2026, 11, 23, 14, 5, 12)],
  ["<134>Dec 23 14:05:12 gw-1 filterlog[312]: 5,,,1000,em0,match,block,in,4", local(2026, 11, 23, 14, 5, 12)],
  ["Dec  3 04:05:12 gw-1 kernel: DROP IN=eth0", local(2026, 11, 3, 4, 5, 12)],
  ["Dec 24 23:05:12 gw-1", local(2025, 11, 24, 23, 5, 12)],
  ["Dec 23 2026 14:05:12: %ASA-6-302013: Built inbound TCP", local(2026, 11, 23, 14, 5, 12)],
  ['192.0.2.7 - - [23/Dec/2026:14:05:12 -0500] "GET / HTTP/1.1" 200', utc(2026, 11, 23, 19, 5, 12)],
  ["1798034712", new Date(1798034712000)],
  ["1798034712.123 192.0.2.7 TCP_MISS/200", new Date(1798034712000)],
  ["1798034712345", new Date(1798034712345)],
])("%s is read as a time", (text, want) => {
  expect(timeIn(text, false, now)).toEqual(want);
});

test("without a zone it can be UTC, and a zone in the text wins", () => {
  expect(timeIn("2026-12-23 14:05", true, now)).toEqual(utc(2026, 11, 23, 14, 5));
  expect(timeIn("Dec 23 14:05:12", true, now)).toEqual(utc(2026, 11, 23, 14, 5, 12));
  expect(timeIn("2026-12-23 14:05 +0200", true, now)).toEqual(utc(2026, 11, 23, 12, 5));
});

// Whether 3/4 is in March or April, nobody can tell. Better not to answer than about another day.
test.each(["", "yesterday", "192.0.2.7", "03/04/2026 14:05", "2026-13-01 10:00", "2026-12-23 25:00", "00:00:5e:00:53:07", "14:05:12"])("%j isn't one", (text) => {
  expect(timeIn(text, false, now)).toBeUndefined();
});

test("the field shows a time the way that it reads it", () => {
  const at = local(2026, 0, 2, 3, 4, 5);
  expect(forField(at, false)).toBe("2026-01-02 03:04:05");
  expect(timeIn(forField(at, true), true)).toEqual(at);
});
