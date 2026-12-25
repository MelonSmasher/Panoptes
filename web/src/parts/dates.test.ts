import { expect, test } from "vitest";
import { dayWords, momentWords, utcDayWords, whenWords } from "./dates";

const now = new Date(2026, 11, 22, 15, 42);

test("this year goes without saying", () => {
  expect(dayWords(new Date(2026, 10, 30), now)).toBe("November 30");
  expect(dayWords(new Date(2025, 10, 30), now)).toBe("November 30, 2025");
  // Some browsers have a comma where others have "at".
  expect(momentWords(new Date(2026, 10, 30, 9, 5), now)).toMatch(/^November 30(,| at) 9:05\sAM$/);
  expect(momentWords(new Date(2027, 0, 1, 0, 0), now)).toMatch(/^January 1, 2027(,| at) 12:00\sAM$/);
});

test("when something was, as short as it can be", () => {
  expect(whenWords(new Date(2026, 11, 22, 9, 5), now)).toMatch(/^at 9:05\sAM$/);
  expect(whenWords(new Date(2026, 11, 21, 23, 59), now)).toMatch(/^yesterday at 11:59\sPM$/);
  expect(whenWords(new Date(2026, 11, 20, 23, 59), now)).toBe("on December 20");
});

test("a day of the server's is that day wherever somebody is, and so is its year", () => {
  const first = new Date("2027-01-01");
  expect(utcDayWords(first, first)).toBe("January 1");
  expect(utcDayWords(new Date("2026-12-31"), first)).toBe("December 31, 2026");
});
