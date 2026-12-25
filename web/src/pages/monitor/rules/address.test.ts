import { expect, test } from "vitest";
import { isIgnored, placeOf, readPlace } from "./address";

test.each([
  ["192.0.2.10", "192.0.2.10", 0],
  ["192.0.2.10:22", "192.0.2.10", 22],
  ["2001:db8::1", "2001:db8::1", 0],
  ["[2001:db8::1]:443", "2001:db8::1", 443],
])("%s", (text, ip, port) => {
  expect(readPlace(` ${text} `)).toEqual({ ip, port });
  expect(placeOf({ ip, port })).toBe(text);
});

test.each(["", "22", ":22", "192.0.2.10:", "192.0.2.10:70000", "nas.example.com:22", "192.0.2.10 22"])("%j isn't a place", (text) => {
  expect(readPlace(text)).toBeUndefined();
});

test("a place in one address space isn't the same one elsewhere", () => {
  const [home, lab] = [{ id: "a", name: "home" }, { id: "b", name: "lab" }];
  const at = { ip: "192.0.2.10", port: 22, note: "" };
  expect(placeOf({ ...at, space: home })).toBe("192.0.2.10:22 in home");
  expect(isIgnored([{ ...at, space: home }], { ...at, space: home })).toBe(true);
  expect(isIgnored([{ ...at, space: home }], { ...at, space: lab })).toBe(false);
  // Everywhere includes both, and neither of them is everywhere.
  expect(isIgnored([at], { ...at, space: lab })).toBe(true);
  expect(isIgnored([{ ...at, space: home }], at)).toBe(false);
});
