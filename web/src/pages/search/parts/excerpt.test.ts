import { expect, test } from "vitest";
import { excerpt } from "./excerpt";

const lines = (n: number) => Array.from({ length: n }, (_, i) => `line ${i + 1}`).join("\n");

test("keeps a short banner whole", () => {
  expect(excerpt("a\nb", [])).toEqual({ text: "a\nb", marks: [], before: false, after: false });
});

test("shows the first lines of a longer one", () => {
  expect(excerpt(lines(9), [])).toMatchObject({ text: lines(6), before: false, after: true });
});

test("starts at the line of a match that is further down", () => {
  const data = `${lines(20)}\nServer: OpenSSH`;
  const start = data.indexOf("OpenSSH");
  const part = excerpt(data, [{ start, end: start + 7 }]);
  expect(part).toMatchObject({ text: "Server: OpenSSH", before: true, after: false });
  expect(part.text.slice(part.marks[0]!.start, part.marks[0]!.end)).toBe("OpenSSH");
});

test("cuts one endless line, and still shows the match in it", () => {
  const data = `${"x".repeat(5000)} found ${"y".repeat(5000)}`;
  const start = data.indexOf("found");
  const part = excerpt(data, [{ start, end: start + 5 }]);
  expect(part.text.length).toBeLessThan(600);
  expect(part.text.slice(part.marks[0]!.start, part.marks[0]!.end)).toBe("found");
  expect(part).toMatchObject({ before: true, after: true });
});

test("can be asked for fewer lines", () => {
  expect(excerpt(lines(9), [], 2)).toMatchObject({ text: lines(2), before: false, after: true });
});
