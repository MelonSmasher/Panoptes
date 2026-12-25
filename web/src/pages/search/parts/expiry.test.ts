import { expect, test } from "vitest";
import { expiry, isExpiring } from "./expiry";

const now = Date.UTC(2026, 5, 15, 12);
const day = 86_400_000;
const certificate = (days?: number, expired = days !== undefined && days < 0) => ({
  names: ["a"],
  issuer: "b",
  selfSigned: false,
  expired,
  expires: days === undefined ? undefined : new Date(now + days * day),
});

test.each([
  [-41, "It expired 41 days ago.", true],
  [-1, "It expired 1 day ago.", true],
  [-0.2, "It has just expired.", true],
  [0.5, "It expires within a day.", true],
  [12.4, "It expires in 12 days.", true],
  [45, "It expires in 45 days.", false],
  [200, "It's good until January 1, 2027.", false],
  [(Date.UTC(9999, 11, 31, 23, 59, 59) - now) / day, "It never expires.", false],
])("%d days left", (days, text, alarm) => {
  expect(expiry(certificate(days), now)).toBe(text);
  expect(isExpiring(certificate(days), now)).toBe(alarm);
});

test("without a date, all there is to say is whether it has expired", () => {
  expect(expiry(certificate(undefined, true), now)).toBe("It has expired.");
  expect(isExpiring(certificate(undefined, true), now)).toBe(true);
  expect(expiry(certificate(), now)).toBe("");
  expect(isExpiring(certificate(), now)).toBe(false);
});
