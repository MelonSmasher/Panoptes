import { describe, expect, test } from "vitest";
import type { Front } from "../../parts/Face";
import { forEachSeed, type Random } from "../../test/random";
import { breakAt, layOutBoard, type Board, type Cable, type Neighbor, type Point } from "./board";
import { crossings, lanesOf, type Run } from "./lanes";

const front = (ports: number, uplinks = 0, member = 1): Front => ({
  ports: Array.from({ length: ports }, (_, i) => ({ name: `Gi${member}/0/${i + 1}`, used: true })),
  uplinks: Array.from({ length: uplinks }, (_, i) => ({ name: `Te${member}/1/${i + 1}`, used: true })),
});
const gi = (n: number, member = 1) => `Gi${member}/0/${n}`;

interface Segment {
  id: string;
  a: Point;
  b: Point;
}
const segmentsOf = (id: string, path: Point[]): Segment[] => path.slice(1).map((b, i) => ({ id, a: path[i]!, b }));
const upright = ({ a, b }: Segment) => a.x === b.x;
const span = (s: Segment, axis: "x" | "y") => [Math.min(s.a[axis], s.b[axis]), Math.max(s.a[axis], s.b[axis])] as const;

/** Everything that a map must never do, as words that say what went wrong. */
function problems({ cells, boxes, wires, unknown }: Board): string[] {
  const out: string[] = [];
  const segments = wires.flatMap(({ id, path, stems }) => [path, ...stems].flatMap((p) => segmentsOf(id, p)));
  for (const { id, a, b } of segments) if (a.x !== b.x && a.y !== b.y) out.push(`${id} is slanted`);
  for (const [i, s] of segments.entries()) {
    for (const t of segments.slice(i + 1)) {
      if (s.id === t.id || upright(s) !== upright(t)) continue;
      const [across, along] = upright(s) ? (["x", "y"] as const) : (["y", "x"] as const);
      const [[s1, s2], [t1, t2]] = [span(s, along), span(t, along)];
      if (Math.abs(s.a[across] - t.a[across]) < 2 && Math.min(s2, t2) - Math.max(s1, t1) > 0.5) out.push(`${s.id} and ${t.id} are on one line`);
    }
  }
  const solid: { x: number; y: number; width: number; height: number }[] = [...cells, ...boxes.flatMap((b): { x: number; y: number; width: number; height: number }[] => (b.cells.length > 0 ? b.cells : [b])), ...(unknown ? [unknown] : [])];
  for (const s of segments) {
    const [[x1, x2], [y1, y2]] = [span(s, "x"), span(s, "y")];
    for (const box of solid) if (x2 > box.x + 0.5 && x1 < box.x + box.width - 0.5 && y2 > box.y + 0.5 && y1 < box.y + box.height - 0.5) out.push(`${s.id} goes through a box at ${box.x} ${box.y}`);
  }
  for (const s of segments.filter(upright)) {
    const [y1, y2] = span(s, "y");
    for (const c of cells) if (y2 > c.y + 0.5 && y1 < c.y + c.height - 0.5 && Math.min(Math.abs(s.a.x - c.x), Math.abs(s.a.x - c.x - c.width)) < 2.5) out.push(`${s.id} looks like the edge of ${c.name}`);
  }
  for (const [i, a] of solid.entries()) for (const b of solid.slice(i + 1)) if (a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height) out.push(`two boxes overlap at ${a.x} ${a.y}`);
  return out;
}

/** How many times cables cross on their way, not counting where several become one. */
function crossed({ wires }: Board): number {
  const segments = wires.flatMap(({ id, path }) => segmentsOf(id, path));
  let n = 0;
  for (const s of segments.filter(upright)) {
    for (const t of segments) {
      if (upright(t) || s.id === t.id) continue;
      const [[y1, y2], [x1, x2]] = [span(s, "y"), span(t, "x")];
      if (s.a.x > x1 && s.a.x < x2 && t.a.y > y1 && t.a.y < y2) n++;
    }
  }
  return n;
}

const cable = (port: string | string[], to: string, toPort?: string): Cable => ({ id: `${String(port)}-${to}`, to, ports: [port].flat(), toPort });

describe("the lanes", () => {
  test("cables that go the same way don't cross", () => {
    const left: Run[] = [{ from: 100, to: 10 }, { from: 200, to: 50 }, { from: 300, to: 90 }];
    expect(crossings(left, lanesOf(left).lanes)).toBe(0);
    const right = left.map(({ from, to }) => ({ from: 400 - from, to: 400 - to })).reverse();
    expect(crossings(right, lanesOf(right).lanes)).toBe(0);
  });

  test("those that don't meet share a lane, and one that goes straight down needs none", () => {
    expect(lanesOf([{ from: 10, to: 60 }, { from: 200, to: 260 }, { from: 400, to: 400 }])).toEqual({ lanes: [0, 0, 0], count: 1 });
    expect(lanesOf([{ from: 5, to: 5 }]).count).toBe(0);
  });

  test("one that comes down where another leaves has to wait below it", () => {
    const { lanes } = lanesOf([{ from: 100, to: 10 }, { from: 200, to: 100 }]);
    expect(lanes[1]).toBeGreaterThan(lanes[0]!);
  });

  test("whatever order both ends have, the same one means no crossing", () => {
    forEachSeed(({ below }) => {
      const sorted = (n: number) => [...new Set(Array.from({ length: n }, () => 10 * below(200)))].sort((a, b) => a - b);
      const [from, to] = [sorted(1 + below(30)), sorted(40).map((x) => x + 5)];
      const runs = from.slice(0, to.length).map((x, i) => ({ from: x, to: to[i]! }));
      expect(crossings(runs, lanesOf(runs).lanes)).toBe(0);
    });
  });
});

describe("the board", () => {
  test("a cable from a lower port goes straight down, and one from an upper port beside the one below it", () => {
    const board = layOutBoard({ fronts: [front(48, 2)], neighbors: [{ id: "a" }, { id: "b" }], cables: [cable(gi(1), "a"), cable(gi(48), "b")], width: 1360 });
    const [one, last] = [board.cells[0]!, board.cells[47]!];
    expect(board.wires[0]!.path[0]).toEqual({ x: one.x + one.width, y: one.y + one.height / 2 });
    expect(board.wires[1]!.path[0]).toEqual({ x: last.x + last.width / 2, y: last.y + last.height });
    expect(problems(board)).toEqual([]);
  });

  test("a neighbor is right below its port if it can be", () => {
    const board = layOutBoard({ fronts: [front(48)], neighbors: [{ id: "a" }], cables: [cable(gi(20), "a")], width: 1360 });
    expect(board.wires[0]!.path).toHaveLength(2);
  });

  test("a switch among the neighbors has its own ports, and the cable ends at the right one", () => {
    const small: Neighbor = { id: "a", front: front(24, 2) };
    for (const port of [gi(23), gi(24)]) {
      const board = layOutBoard({ fronts: [front(48, 2)], neighbors: [small], cables: [cable("Te1/1/2", "a", port)], width: 1360 });
      const cell = board.boxes[0]!.cells.find((c) => c.name === port)!;
      const end = board.wires[0]!.path.at(-1)!;
      expect(end.x >= cell.x && end.x <= cell.x + cell.width && end.y >= cell.y && end.y <= cell.y + cell.height).toBe(true);
      expect(problems(board)).toEqual([]);
    }
  });

  test("neighbors are boxes if their ports don't fit next to each other, and go into more rows if those don't either", () => {
    const many = Array.from({ length: 24 }, (_, i): Neighbor => ({ id: `n${i}`, front: front(24) }));
    const board = layOutBoard({ fronts: [front(48)], neighbors: many, cables: many.map((n, i) => cable(gi(2 * i + 1 + (i % 2)), n.id)), width: 1360 });
    expect(board.boxes.every((b) => b.cells.length === 0)).toBe(true);
    expect(new Set(board.boxes.map((b) => b.y)).size).toBeGreaterThan(1);
    expect(board.width).toBe(1360);
    expect([crossed(board), problems(board)]).toEqual([0, []]);
  });

  test("in a smaller window its ports are closer together, and never too small to hit", () => {
    const fronts = [front(48, 2)];
    // The first is a laptop's or a tablet's, at 1,024 pixels with 40 at each side.
    for (const width of [944, 1020, 1100]) {
      const board = layOutBoard({ fronts, neighbors: [{ id: "a" }, { id: "b" }], cables: [cable(gi(1), "a"), cable(gi(48), "b")], width });
      expect(board.width).toBe(width);
      expect(Math.min(...board.cells.map((c) => c.width))).toBeGreaterThanOrEqual(24);
      expect(problems(board)).toEqual([]);
    }
    const large = layOutBoard({ fronts, neighbors: [], cables: [], width: 1360 });
    expect(large.cells[1]!.width).toBe(42);
  });

  test("a stack has the ports of each of its switches", () => {
    const board = layOutBoard({ fronts: [front(48, 2, 1), front(48, 2, 2)], neighbors: [{ id: "a" }, { id: "b" }, { id: "c" }], cables: [cable(gi(1, 1), "a"), cable(gi(2, 1), "b"), cable(gi(1, 2), "c")], width: 1360 });
    expect(board.banks).toHaveLength(2);
    expect(problems(board)).toEqual([]);
  });

  test("two neighbors on one port each have a cable of their own", () => {
    for (const port of [gi(3), gi(4)]) {
      const board = layOutBoard({ fronts: [front(8)], neighbors: [{ id: "a" }, { id: "b" }], cables: [cable(port, "a"), cable(port, "b")], width: 1360 });
      expect([crossed(board), problems(board)]).toEqual([0, []]);
    }
  });

  test("a cable whose port nobody knows leaves from a place of its own", () => {
    const board = layOutBoard({ fronts: [front(8)], neighbors: [{ id: "a" }, { id: "b" }], cables: [cable([], "a"), cable(gi(3), "b")], width: 1360 });
    expect(board.unknown).toBeDefined();
    expect(problems(board)).toEqual([]);
  });

  test("that place is clear of what leaves beside the last ports", () => {
    const names = Array.from({ length: 11 }, (_, i) => `n${i}`);
    const board = layOutBoard({ fronts: [front(0, 2, 1), front(0, 2, 2)], neighbors: names.map((id) => ({ id })), cables: [...names.slice(1).map((id, i) => cable(`Te${1 + (i % 2)}/1/1`, id)), cable([], "n0")], width: 1360 });
    expect(problems(board)).toEqual([]);
  });

  /** Some site: a switch or a stack of them, and whatever is connected to it. */
  function anySite({ below, pick }: Random, most: number) {
    const members = below(4) === 0 ? 1 + below(4) : 1;
    const fronts = Array.from({ length: members }, (_, m) => front(pick([0, 5, 8, 24, 48, 52, 96]), pick([0, 1, 2, 4, 8]), m + 1));
    const ports = fronts.flatMap((f) => [...f.ports, ...f.uplinks].map((p) => p.name));
    const left = [...ports];
    // Now and then, something else is on the same port already.
    const take = () => (below(15) === 0 ? pick(ports) : left.splice(below(left.length), 1)[0]!);
    const neighbors = Array.from({ length: 1 + below(most) }, (_, i): Neighbor => ({ id: `n${i}`, front: below(3) === 0 ? front(pick([0, 8, 24, 48, 96]), pick([0, 2, 4])) : undefined }));
    return { fronts, neighbors, take, left, width: pick([640, 944, 1120, 1360, 1800]) };
  }

  test("no two cables are on one line, and none goes through a box, whatever is connected to what", () => {
    forEachSeed((random) => {
      const { below, pick } = random;
      const { fronts, neighbors, take, left, width } = anySite(random, 40);
      const cables = neighbors.flatMap((n) => {
        const used = new Set<string>();
        return Array.from({ length: 1 + (below(5) === 0 ? below(3) : 0) }, (_, k): Cable[] => {
          const own = Array.from({ length: below(6) === 0 ? 1 + below(4) : 1 }, () => (left.length > 0 ? take() : undefined)).filter((p) => p !== undefined && below(20) > 0) as string[];
          const all = n.front ? [...n.front.ports, ...n.front.uplinks].map((p) => p.name).filter((p) => !used.has(p)) : [];
          const toPort = all.length > 0 && below(4) > 0 ? pick(all) : undefined;
          if (toPort) used.add(toPort);
          return [{ id: `${n.id} ${k}`, to: n.id, ports: [...new Set(own)], toPort }];
        }).flat();
      });
      expect(problems(layOutBoard({ fronts, neighbors: neighbors.filter((n) => cables.some((c) => c.to === n.id)), cables, width }))).toEqual([]);
    });
  });

  test("with one cable for each neighbor, none has to cross another", () => {
    forEachSeed((random) => {
      const { fronts, neighbors, take, left, width } = anySite(random, 60);
      // Which port it is at the other end can make them cross, and nobody can do anything about that.
      const cables = neighbors.flatMap((n) => (left.length > 0 ? [cable(take(), n.id)] : []));
      const board = layOutBoard({ fronts, neighbors: neighbors.filter((n) => cables.some((c) => c.to === n.id)), cables, width });
      expect([crossed(board), problems(board)]).toEqual([0, []]);
    });
  });
});

test("a blocked cable's mark is on the cable, and never on a box", () => {
  forEachSeed(({ below, pick }) => {
    const ports = Array.from({ length: 48 }, (_, i) => gi(i + 1));
    const neighbors = Array.from({ length: 1 + below(30) }, (_, i): Neighbor => ({ id: `n${i}`, front: below(3) === 0 ? front(24, 2) : undefined }));
    const cables = neighbors.map((n) => cable(ports.splice(below(ports.length), 1 + below(2)), n.id, n.front && pick([gi(1), gi(2), gi(24)])));
    const board = layOutBoard({ fronts: [front(48)], neighbors, cables, width: pick([944, 1360, 1880]) });
    for (const { id, path } of board.wires) {
      const at = breakAt(id, board, 6)!;
      expect(segmentsOf(id, path).some((s) => upright(s) && s.a.x === at.x && span(s, "y")[0] <= at.y && span(s, "y")[1] >= at.y)).toBe(true);
      expect(at.y).toBeGreaterThan(board.faceHeight);
      expect(board.boxes.filter((b) => at.x + 6 > b.x && at.x - 6 < b.x + b.width && at.y + 4 > b.y && at.y - 4 < b.y + b.height)).toEqual([]);
    }
  });
});

test("there's room below a neighbor for what's said about it", () => {
  const cables: Cable[] = [{ id: "a", to: "sw", ports: [gi(1)], toPort: gi(2) }];
  const below = (notes: number, own?: Front) => {
    const { boxes, height } = layOutBoard({ fronts: [front(48)], neighbors: [{ id: "sw", front: own, notes }], cables, width: 1360 });
    return height - boxes[0]!.y - boxes[0]!.height;
  };
  // Its name and what it is take 46 pixels if it's drawn with its ports, and nothing if they're in the box. A line has 28.
  expect([0, 1, 2].map((n) => below(n, front(24)) >= 46 + n * 28)).toEqual([true, true, true]);
  expect([0, 1, 2].map((n) => below(n) >= n * 28)).toEqual([true, true, true]);
});
