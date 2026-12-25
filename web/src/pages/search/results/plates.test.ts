import { expect, test } from "vitest";
import { forEachSeed } from "../../../test/random";
import { fitting } from "./plates";

test("as many plates as there's room for, and eight at the most", () => {
  const ports = [22, 80, 111, 139, 443, 445, 2049, 3260, 5432, 8080];
  expect([600, 250, 120, 60, 30, 20].map((width) => fitting(ports, 0, width))).toEqual([8, 6, 3, 1, 0, undefined]);
  expect(fitting([22, 80], 0, 600)).toBe(2);
  expect(fitting([], 0, 600)).toBe(0);
  // The number of those that aren't listed takes room too.
  expect([fitting([22, 80], 0, 56), fitting([22, 80], 12, 56)]).toEqual([2, 1]);
});

test("more room never shows fewer", () => {
  forEachSeed(({ below }) => {
    const ports = Array.from({ length: below(70) }, () => 1 + below(65_535));
    const unlisted = below(3) * below(400);
    let before = -1;
    for (let width = 0; width < 500; width += 1 + below(30)) {
      const shown = fitting(ports, unlisted, width) ?? -1;
      expect(shown).toBeGreaterThanOrEqual(before);
      before = shown;
    }
    expect(before).toBe(Math.min(8, ports.length));
  });
});
