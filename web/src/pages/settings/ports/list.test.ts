import { expect, test } from "vitest";
import { readPorts, writePorts } from "./list";

test.each([
  ["", []],
  ["22", [22]],
  ["22, 80, 443", [22, 80, 443]],
  ["8000, 8001", [8000, 8001]],
  ["22, 8000-8003, 9100", [22, 8000, 8001, 8002, 8003, 9100]],
  ["1, 65534, 65535", [1, 65534, 65535]],
])("%j", (text, ports) => {
  expect(writePorts(ports)).toBe(text);
  expect(readPorts(text, "tcp")).toEqual(ports);
});

test("reads them however they're separated, and each once", () => {
  expect(readPorts(" 443;80\n22 21 – 23,80 ", "tcp")).toEqual([21, 22, 23, 80, 443]);
  expect(readPorts("21 -23", "tcp")).toEqual([21, 22, 23]);
});

test.each(["0", "65536", "ssh", "80-70", "80-", "-80", "80/tcp", "1-2-3"])("%j isn't a port", (text) => {
  expect(() => readPorts(`22, ${text}`, "udp")).toThrow(expect.objectContaining({ field: "udp" }));
});

test("a list has an end", () => {
  expect(readPorts("1-1000", "tcp")).toHaveLength(1000);
  expect(() => readPorts("1-65535", "tcp")).toThrow("A list can have up to 1,000 ports.");
});
