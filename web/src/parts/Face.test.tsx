import { cleanup, render } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { Face, faceSizes, frontOf, frontsOf, layOutFace, socketOf, type Front } from "./Face";

afterEach(cleanup);

const port = (name: string, more = {}) => ({ name, physical: true, attachedCount: 0, status: "down", ...more });
const front = (n: number, uplinks = 0): Front => ({
  ports: Array.from({ length: n }, (_, i) => ({ name: `Gi1/0/${i + 1}`, used: i % 3 === 0 })),
  uplinks: Array.from({ length: uplinks }, (_, i) => ({ name: `Te1/1/${i + 1}`, used: true })),
});

test("odd ports are above, even ones below, with a gap after every twelve and wider uplinks at the end", () => {
  const { cells, width, height } = layOutFace(front(24, 2), faceSizes.small);
  const at = (i: number) => [cells[i]!.x, cells[i]!.y, cells[i]!.width];
  expect([at(0), at(1), at(2), at(11), at(12)]).toEqual([[0, 0, 5], [0, 8, 5], [6, 0, 5], [30, 8, 5], [38, 0, 5]]);
  expect([at(24), at(25)]).toEqual([[76, 0, 8], [76, 8, 8]]);
  expect([width, height]).toEqual([84, 15]);
});

test("the port that's meant is solid, with a pointer at its side", () => {
  const some = front(3, 1);
  const { rerender } = render(<Face front={some} chosen="Gi1/0/2" />);
  expect([...document.querySelectorAll("rect")].map((r) => r.getAttribute("class"))).toEqual(["face__used", "face__chosen", "face__free", "face__used"]);
  const height = () => Number(document.querySelector("svg")!.getAttribute("height"));
  expect(document.querySelector("path")!.getAttribute("d")).toMatch(/l-5-6z$/); // from below
  // There's room above too, so that the next line's face is at the same height.
  expect(height()).toBe(29);
  rerender(<Face front={some} chosen="Te1/1/1" />);
  expect(document.querySelector("path")!.getAttribute("d")).toMatch(/^M[\d.]+ 0h10l-5 6z$/);
  rerender(<Face front={some} chosen="gone" />);
  expect(document.querySelector("path")).toBeNull();
  expect(height()).toBe(15);
  rerender(<Face front={{ ports: [{ name: "1", used: true, marked: true }, { name: "2", used: true }], uplinks: [] }} chosen="1" />);
  // Without a corner, for whoever doesn't see the red.
  expect(document.querySelector(".face__marked")!.getAttribute("d")).toMatch(/^M0 \d+h2l3 3v4h-5z$/);
  expect([...document.querySelectorAll("rect")].map((r) => r.getAttribute("class"))).toEqual(["face__used"]);
  rerender(<Face front={{ ports: [], uplinks: [] }} />);
  expect(document.querySelector("svg")).toBeNull();
});

test("nothing overlaps or is outside of the drawing, however many ports there are", () => {
  for (const [n, uplinks] of [[1, 0], [7, 1], [48, 4], [49, 2], [96, 4], [0, 2]] as const) {
    for (const size of ["small", "large"] as const) {
      const some = front(n, uplinks);
      for (const chosen of [undefined, "Gi1/0/1", "Gi1/0/48", "Gi1/0/49", "Gi1/0/96", "Te1/1/2"]) {
        render(<Face front={some} chosen={chosen} size={size} />);
        const [width, height] = ["width", "height"].map((a) => Number(document.querySelector("svg")!.getAttribute(a))) as [number, number];
        const places = [...document.querySelectorAll("rect")].map((r) => ["x", "y", "width", "height"].map((a) => Number(r.getAttribute(a))) as [number, number, number, number]);
        expect(places).toHaveLength(n + uplinks);
        for (const [x, y, w, h] of places) expect(x >= 0 && y >= 0 && x + w <= width && y + h <= height).toBe(true);
        for (const [i, [x, y, w, h]] of places.entries()) for (const [x2, y2] of places.slice(i + 1)) expect(x2 >= x + w || y2 >= y + h || x2 < x || y2 < y).toBe(true);
        cleanup();
      }
    }
  }
});

test("of a stack, it's the switch with the port, without what no cable goes into", () => {
  const stack = [port("Gi1/0/1"), port("Gi1/0/2", { status: "up" }), port("Te1/1/1"), port("Gi2/0/1", { attachedCount: 1 }), port("Gi2/0/2"), port("Te2/1/1", { status: "up" }), port("Vlan1", { physical: false })];
  const names = ({ ports, uplinks }: Front) => [ports.map((p) => p.name), uplinks.map((p) => p.name)];
  expect(frontOf(stack, "Gi2/0/1")).toEqual({ ports: [{ name: "Gi2/0/1", used: true }, { name: "Gi2/0/2", used: false }], uplinks: [{ name: "Te2/1/1", used: true }] });
  expect(names(frontOf(stack, "Te1/1/1"))).toEqual([["Gi1/0/1", "Gi1/0/2"], ["Te1/1/1"]]);
  expect(names(frontOf([port("1"), port("2"), port("sfp1")], "2"))).toEqual([["1", "2"], ["sfp1"]]);
  expect(frontOf([], "x")).toEqual({ ports: [], uplinks: [] });
  expect(["Gi1/0/14", "7", "Management"].map(socketOf)).toEqual(["14", "7", ""]);
});

test("each switch with colon-numbered ports keeps its sockets and can be chosen", () => {
  const stack = [1, 2, 3, 4].flatMap((unit) => Array.from({ length: 56 }, (_, i) => port(`${unit}:${i + 1}`)));
  expect(frontsOf(stack).map((front) => front.ports.length)).toEqual([56, 56, 56, 56]);
  expect(frontOf(stack, "4:53").ports[55]?.name).toBe("4:56");
});
