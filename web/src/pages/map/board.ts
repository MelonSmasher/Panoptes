import type { Front, FacePort } from "../../parts/Face";
import { lanesOf, near, type Run } from "./lanes";

export interface Point {
  x: number;
  y: number;
}

/** A port on the switch at the top, or on a smaller one below it. */
export interface Cell extends FacePort {
  x: number;
  y: number;
  width: number;
  height: number;
  /** The first two rows are bank 0, and so on. */
  bank: number;
  above: boolean;
  uplink: boolean;
}

/** Something at the other end of a cable. */
export interface Neighbor {
  id: string;
  /** Its own ports, if it's a switch whose ports are known. It's drawn as a box if there's no room for them. */
  front?: Front;
  /** How many lines there are below its name, such as that it doesn't answer. */
  notes?: number;
}

/** What goes from the switch at the top to one of its neighbors. */
export interface Cable {
  id: string;
  to: string;
  /** Its ports at the top. Several work as one cable. None, if nobody knows. */
  ports: string[];
  /** The port at the other end, if it's known and drawn. */
  toPort?: string;
}

export interface Box {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
  /** Its ports, if they're drawn. */
  cells: Cell[];
}

export interface Wire {
  id: string;
  path: Point[];
  /** From the second and further ports of several to where they become one. */
  stems: Point[][];
}

export interface Board {
  width: number;
  height: number;
  /** How far down the switch at the top goes. */
  faceHeight: number;
  cells: Cell[];
  /** Where the names over each bank stand: the line right above it, in pixels. */
  banks: number[];
  /** Where cables leave whose port isn't known. */
  unknown?: { x: number; y: number; width: number; height: number };
  boxes: Box[];
  wires: Wire[];
}

/** In pixels. A port with its gap is always as wide, so that the gap can grow for the cables in it. */
export const sizes = { pitch: 46, height: 30, down: 4, block: 14, uplink: 60, uplinks: 48, names: 34, box: 140, boxHeight: 56, gap: 28, cell: 20, cellHeight: 21, cellGap: 3, nameHeight: 46, noteHeight: 28 };
const blockOf = 12;
const bankOf = 48;
const narrowest = 24;
/** Ports move together this far if there's less room, and are square then. */
const tightest = 32;
/** With more rows than these, the cables between them are bundles that nobody can follow, and a list is easier to read. */
const mostRows = 6;
const laneStep = 16;
const tightStep = 8;

interface Options {
  /** The switch at the top. One for each of several that are stacked. */
  fronts: Front[];
  neighbors: Neighbor[];
  cables: Cable[];
  /** How wide it may be. If that's not enough for the switch itself, it's wider. */
  width: number;
}

export function layOutBoard({ fronts, neighbors, cables, width }: Options): Board {
  const used = new Map<string, number>();
  // Several neighbors can be on one port, with something in between that nobody hears. Each has a cable of its own.
  const places = new Map(cables.map((c) => [c.id, (c.ports.length > 0 ? c.ports : [""]).map((port) => {
    const nth = used.get(port) ?? 0;
    used.set(port, nth + 1);
    return placeOf(port, nth);
  })]));
  const face = topFace(fronts, used, pitchFor(fronts, width));
  const wide = Math.max(width, face.width);
  const exitsOf = (cable: Cable): Exit[] => places.get(cable.id)!.map((place) => face.exits.get(place)!);
  const exitOf = (cable: Cable): Exit => exitsOf(cable)[0]!;

  // Several ports that work as one become one right below the switch, each group at a height of its own.
  const bundles = cables.filter((c) => c.ports.length > 1);
  const spans = bundles.map((c) => {
    const xs = exitsOf(c).map((e) => e.x);
    return { from: Math.min(...xs), to: Math.max(...xs) };
  });
  const joinAt = stack(spans);
  const joinHeight = bundles.length > 0 ? 10 + tightStep * (Math.max(...joinAt) + 1) : 0;
  const joinY = (cable: Cable) => face.height + 10 + tightStep * joinAt[bundles.indexOf(cable)]!;

  const placed = place(ordered(neighbors, cables, exitOf), exitOf, wide);
  const boxes: Box[] = [];
  const paths = new Map(
    cables.map((c) => {
      const exit = exitOf(c);
      return [c.id, c.ports.length > 1 ? [{ x: exit.x, y: joinY(c) }] : [...exit.start]];
    }),
  );
  let top = face.height + joinHeight;
  let starts = new Map(cables.map((c) => [c.id, exitOf(c).x]));
  for (const row of placed.rows) {
    const ends = new Map(row.ends);
    const passing = [...ends.keys()];
    const runs = passing.map((id): Run => ({ from: starts.get(id)!, to: ends.get(id)! }));
    const { lanes, count } = lanesOf(runs);
    const step = count > 8 ? tightStep : laneStep;
    const zone = Math.max(boxes.length === 0 ? 96 : 40, 24 + step * (count + 1));
    const first = top + (zone - step * Math.max(0, count - 1)) / 2;
    passing.forEach((id, i) => {
      const { from, to } = runs[i]!;
      if (from === to) return;
      const y = first + lanes[i]! * step;
      paths.get(id)!.push({ x: from, y }, { x: to, y });
    });
    top += zone;
    let height = sizes.boxHeight;
    let bottom = 0;
    for (const { neighbor, x, cells, width: boxWidth } of row.boxes) {
      const own = cells.map((cell) => ({ ...cell, x: cell.x + x, y: cell.y + top }));
      const boxHeight = own.length > 0 ? 2 * sizes.cellHeight + sizes.cellGap : sizes.boxHeight;
      boxes.push({ id: neighbor.id, x, y: top, width: boxWidth, height: boxHeight, cells: own });
      height = Math.max(height, boxHeight);
      bottom = Math.max(bottom, boxHeight + (own.length > 0 ? sizes.nameHeight : 0) + (neighbor.notes ?? 0) * sizes.noteHeight + 4);
      for (const cable of cables) {
        if (cable.to !== neighbor.id) continue;
        const cell = own.find((c) => c.name === cable.toPort);
        const at = ends.get(cable.id)!;
        // One in the lower row is reached through the gap beside it.
        if (cell && !cell.above) paths.get(cable.id)!.push({ x: at, y: cell.y + cell.height / 2 }, { x: cell.x + cell.width, y: cell.y + cell.height / 2 });
        else paths.get(cable.id)!.push({ x: at, y: top });
      }
    }
    // There's room below each for its name, or for what's wrong with it.
    top += Math.max(bottom, height + (row.boxes.some((b) => b.cells.length > 0) ? 46 : 32));
    starts = ends;
  }
  const wires = cables.map((c): Wire => {
    const exit = exitOf(c);
    const y = c.ports.length > 1 ? joinY(c) : 0;
    const stems = c.ports.length > 1 ? exitsOf(c).map((own) => [...own.start, { x: own.x, y }, { x: exit.x, y }].filter((at, i, all) => i === 0 || at.x !== all[i - 1]!.x || at.y !== all[i - 1]!.y)) : [];
    return { id: c.id, path: tidy(paths.get(c.id)!), stems };
  });
  return { width: Math.max(wide, placed.width), height: top, faceHeight: face.height, cells: face.cells, banks: face.banks, unknown: face.unknown, boxes, wires };
}

/**
 * Where to put the mark on a cable that's blocked, which goes this far to both sides. Cables can be so close that it would lie
 * on the next one too, so it's on the longest way down that has a place by itself, or else in the middle of the longest one.
 */
export function breakAt(id: string, { wires, boxes, faceHeight }: Board, half: number): Point | undefined {
  const path = wires.find((w) => w.id === id)?.path ?? [];
  const end = path.at(-1);
  const down = path
    .slice(1)
    .map((b, i) => ({ x: b.x, top: Math.max(Math.min(path[i]!.y, b.y), faceHeight), bottom: Math.max(path[i]!.y, b.y), upright: path[i]!.x === b.x }))
    .filter((s) => s.upright && s.bottom > s.top)
    .toSorted((a, b) => b.bottom - b.top - (a.bottom - a.top));
  // Other cables can be thick.
  const others = wires.filter((w) => w.id !== id).flatMap((w) => [w.path, ...w.stems].flatMap((p) => p.slice(1).map((b, i) => ({ left: Math.min(p[i]!.x, b.x) - 3, right: Math.max(p[i]!.x, b.x) + 3, top: Math.min(p[i]!.y, b.y) - 3, bottom: Math.max(p[i]!.y, b.y) + 3 }))));
  const taken = [...others, ...boxes.map((b) => ({ left: b.x, right: b.x + b.width, top: b.y, bottom: b.y + b.height }))];
  const isFree = (x: number, y: number) => taken.every((t) => t.right < x - half - 1 || t.left > x + half + 1 || t.bottom < y - 5 || t.top > y + 5);
  // Both ends have a mark of their own once the cable is chosen, so it keeps away from those if it can.
  for (const ends of [20, 9]) {
    for (const { x, top, bottom } of down) {
      const [from, to] = [top + (top === faceHeight ? ends : 8), bottom - (bottom === end!.y ? ends : 8)];
      const middle = Math.round((from + to) / 2);
      for (let off = 0; off <= (to - from) / 2; off++) for (const y of [middle + off, middle - off]) if (y >= from && y <= to && isFree(x, y)) return { x, y };
    }
  }
  return down[0] && { x: down[0].x, y: Math.round((down[0].top + down[0].bottom) / 2) };
}

/** As wide as ports can be if the whole switch is to fit. */
function pitchFor(fronts: Front[], width: number): number {
  const columns = Math.max(1, ...fronts.map((f) => Math.min(Math.ceil(f.ports.length / 2), bankOf / 2)));
  const over = topFace(fronts, new Map()).width - width;
  return Math.max(tightest, sizes.pitch - Math.max(0, Math.ceil(over / columns)));
}

/** Without points that are on the way anyway. */
const tidy = (path: Point[]) => path.filter((p, i, all) => i === 0 || i === all.length - 1 || !((all[i - 1]!.x === p.x && p.x === all[i + 1]!.x) || (all[i - 1]!.y === p.y && p.y === all[i + 1]!.y)));

/** Heights for spans, so that those that would touch are at different ones. */
function stack(spans: Run[]): number[] {
  const at: number[] = [];
  spans.forEach((span, i) => {
    let level = 0;
    while (spans.slice(0, i).some((other, j) => at[j] === level && other.from - near * 2 <= span.to && span.from - near * 2 <= other.to)) level++;
    at.push(level);
  });
  return at;
}

const placeOf = (port: string, nth: number) => `${nth} ${port}`;

interface Exit {
  /** Where the cable is once it's below the switch. */
  x: number;
  /** From the port to there. */
  start: Point[];
}

interface TopFace {
  cells: Cell[];
  banks: number[];
  width: number;
  height: number;
  /** By port, and which of the cables on it. */
  exits: Map<string, Exit>;
  unknown?: Board["unknown"];
}

/**
 * The switch at the top: its ports in two rows for every 48, and its uplinks at the right end. A
 * cable from the last row goes straight down. One from a row above goes through the gap beside its
 * port, which is as wide as the cables in it need.
 */
function topFace(fronts: Front[], used: Map<string, number>, pitch = sizes.pitch): TopFace {
  const { height: tall, down, block, uplink, uplinks: before, names } = sizes;
  const columnsOf = (n: number) => Math.min(Math.ceil(n / 2), bankOf / 2);
  const columnAt = (column: number) => column * pitch + Math.floor((column * 2) / blockOf) * block;
  const most = Math.max(0, ...fronts.map((f) => columnsOf(f.ports.length)));
  const end = most > 0 ? columnAt(most - 1) + pitch : 0;
  const cells: Cell[] = [];
  const banks: number[] = [];
  let y = 0;
  let bank = 0;
  for (const { ports, uplinks } of fronts) {
    const own = Math.max(1, Math.ceil(ports.length / bankOf));
    for (let b = 0; b < own; b++, bank++) {
      const top = y + names;
      banks.push(top);
      const cell = (port: FacePort, i: number, x: number, width: number, isUplink: boolean): Cell => ({ ...port, x, y: top + (i % 2) * (tall + down), width, height: tall, bank, above: i % 2 === 0, uplink: isUplink });
      ports.slice(b * bankOf, (b + 1) * bankOf).forEach((port, i) => cells.push(cell(port, i, columnAt(Math.floor(i / 2)), pitch - down, false)));
      if (b === 0) uplinks.forEach((port, i) => cells.push(cell(port, i, end + before + Math.floor(i / 2) * (uplink + down), uplink, true)));
      y = top + 2 * tall + down + down;
    }
  }
  const height = y;

  const exits = new Map<string, Exit>();
  // Which ports are above each other, by where their column starts.
  for (const column of Map.groupBy(cells, (c) => c.x).values()) {
    const lowest = Math.max(...column.map((c) => c.y));
    const aside = column
      .filter((c) => c.y < lowest)
      .flatMap((cell) => Array.from({ length: used.get(cell.name) ?? 0 }, (_, nth) => ({ cell, nth, y: cell.y + (tall * (nth + 1)) / ((used.get(cell.name) ?? 0) + 1) })))
      .toSorted((a, b) => b.y - a.y);
    // With some paper on both sides, or a cable looks like the edge of a port.
    const gap = aside.length > 0 ? near * aside.length + down : down;
    // A tall stack with many cables in one column needs more room between all of them.
    if (!column[0]!.uplink && gap > pitch - narrowest) return topFace(fronts, used, narrowest + gap);
    // The port gets narrower for them, and stays where it is.
    if (gap > down) for (const cell of column) cell.width = Math.max(narrowest, cell.width - (gap - down));
    aside.forEach(({ cell, nth, y }, lane) => {
      const right = cell.x + cell.width;
      // The lowest one is right beside the ports, so the others get past it on the outside.
      const x = right + down / 2 + near * (lane + 0.5);
      exits.set(placeOf(cell.name, nth), { x, start: [{ x: right, y }, { x, y }] });
    });
    for (const cell of column) {
      if (cell.y < lowest) continue;
      const n = used.get(cell.name) ?? 0;
      for (let nth = 0; nth < n; nth++) {
        const x = cell.x + (cell.width * (nth + 1)) / (n + 1);
        exits.set(placeOf(cell.name, nth), { x, start: [{ x, y: cell.y + tall }] });
      }
    }
  }
  let width = Math.max(0, ...cells.map((c) => c.x + c.width));
  let unknown: Board["unknown"];
  // Cables whose port isn't known, or isn't one of these, share a place of their own.
  const known = new Set(cells.map((c) => c.name));
  const lost = [...used].flatMap(([port, n]) => (known.has(port) ? [] : Array.from({ length: n }, (_, nth) => placeOf(port, nth))));
  if (lost.length > 0 || cells.length === 0) {
    // There can be cables beside the last ports, too.
    const x = width > 0 ? Math.max(width + 24, ...[...exits.values()].map((e) => e.x + 2 * near)) : 0;
    unknown = { x, y: Math.max(names, height - tall - down), width: Math.max(pitch - down, 2 * near * (lost.length + 1)), height: tall };
    lost.forEach((place, i) => {
      const at = x + (unknown!.width * (i + 1)) / (lost.length + 1);
      exits.set(place, { x: at, start: [{ x: at, y: unknown!.y + tall }] });
    });
    width = x + unknown.width;
  }
  return { cells, banks, width, height: Math.max(height, unknown ? unknown.y + tall + down : 0), exits, unknown };
}

const cablesOf = (neighbor: Neighbor, cables: Cable[]) => cables.filter((c) => c.to === neighbor.id);
const mean = (all: number[]) => all.reduce((sum, n) => sum + n, 0) / Math.max(1, all.length);

type Ordered = { neighbor: Neighbor; cables: Cable[]; middle: number }[];

/** From left to right as their cables leave the switch, so that as few as possible have to cross. */
function ordered(neighbors: Neighbor[], cables: Cable[], exitOf: (c: Cable) => Exit): Ordered {
  const all = neighbors
    .map((neighbor) => {
      const own = cablesOf(neighbor, cables).toSorted((a, b) => exitOf(a).x - exitOf(b).x);
      return { neighbor, cables: own, middle: mean(own.map((c) => exitOf(c).x)) };
    })
    .toSorted((a, b) => a.middle - b.middle);
  /** How many of their cables cross if the first one is on the left. */
  const crossed = (left: Ordered[number], right: Ordered[number]) => left.cables.reduce((sum, a) => sum + right.cables.filter((b) => exitOf(a).x > exitOf(b).x).length, 0);
  for (let helped = true; helped; ) {
    helped = false;
    for (let i = 1; i < all.length; i++) {
      if (crossed(all[i - 1]!, all[i]!) <= crossed(all[i]!, all[i - 1]!)) continue;
      [all[i - 1], all[i]] = [all[i]!, all[i - 1]!];
      helped = true;
    }
  }
  return all;
}

interface Row {
  boxes: { neighbor: Neighbor; x: number; width: number; cells: Cell[] }[];
  /** Where each cable is at the bottom of what's above this row: at its box, or at the gap that it goes through. */
  ends: [cable: string, x: number][];
}

/** The ports of a neighbor, from its own left upper corner. */
function smallFace({ ports, uplinks }: Front): { cells: Cell[]; width: number } {
  const { cell: wide, cellHeight: tall, cellGap: gap } = sizes;
  const columns = Math.ceil(ports.length / 2);
  const columnAt = (column: number) => column * (wide + gap) + Math.floor((column * 2) / blockOf) * gap;
  const start = columns > 0 ? columnAt(columns - 1) + wide + 3 * gap : 0;
  const cell = (port: FacePort, i: number, x: number, width: number, uplink: boolean): Cell => ({ ...port, x, y: (i % 2) * (tall + gap), width, height: tall, bank: 0, above: i % 2 === 0, uplink });
  const cells = [...ports.map((p, i) => cell(p, i, columnAt(Math.floor(i / 2)), wide, false)), ...uplinks.map((p, i) => cell(p, i, start + Math.floor(i / 2) * (30 + gap), 30, true))];
  return { cells, width: Math.max(0, ...cells.map((c) => c.x + c.width)) };
}

/**
 * Puts the neighbors into rows, each as close to its cables as there's room for. If one row isn't
 * enough, they take turns, and a cable to a lower row goes through the gap right after the box
 * before it, so that the order stays the same and nothing has to cross.
 */
function place(all: Ordered, exitOf: (c: Cable) => Exit, width: number): { rows: Row[]; width: number } {
  const room = (n: number) => sizes.gap + 3 * near * n;
  const faces = all.map(({ neighbor }) => (neighbor.front && neighbor.front.ports.length > 0 && neighbor.front.ports.length <= bankOf ? smallFace(neighbor.front) : undefined));
  const boxOf = (i: number) => Math.max(sizes.box, 2 * near * (all[i]!.cables.length + 2));
  const oneRow = all.reduce((sum, _, i) => sum + (faces[i]?.width ?? boxOf(i)), 0) + sizes.gap * (all.length - 1);
  const drawn = oneRow <= width;
  const fits = (rows: number) =>
    Array.from({ length: rows }, (_, r) => all.reduce((sum, _, i) => sum + (i % rows === r ? boxOf(i) : i % rows > r ? 3 * near * all[i]!.cables.length : 0) + (i % rows === r ? sizes.gap : 0), 0) - sizes.gap).every((w) => w <= width);
  let count = 1;
  if (!drawn) while (count < mostRows && !fits(count)) count++;

  const rows: Row[] = [];
  let widest = 0;
  for (let r = 0; r < count; r++) {
    const own = all.flatMap((one, i) => (i % count === r ? [{ ...one, i, face: drawn ? faces[i] : undefined, width: (drawn ? faces[i]?.width : undefined) ?? boxOf(i) }] : []));
    // The cables that go past this row, by the box that they come after.
    const past = own.map(({ i }) => all.slice(i + 1, i + count - r).flatMap((o) => o.cables));
    const xs: number[] = [];
    own.forEach((one, at) => {
      const least = at === 0 ? 0 : xs[at - 1]! + own[at - 1]!.width + room(past[at - 1]!.length);
      xs.push(Math.max(least, one.middle - one.width / 2));
    });
    // Whatever went over the right edge pushes back from there.
    let edge = width;
    for (let at = own.length - 1; at >= 0; at--) {
      const needs = past[at]!.length > 0 && at === own.length - 1 ? room(past[at]!.length) : 0;
      xs[at] = Math.min(xs[at]!, edge - needs - own[at]!.width);
      edge = xs[at]! - (at > 0 ? room(past[at - 1]!.length) : 0);
    }
    if (xs[0]! < 0) {
      // There's more than fits, so it gets wider instead.
      xs.forEach((_, at) => (xs[at] = at === 0 ? 0 : xs[at - 1]! + own[at - 1]!.width + room(past[at - 1]!.length)));
    }

    // Where the cables come from in this row, which nothing else may come down on.
    const from = new Map(all.flatMap(({ cables }, i) => (i % count >= r ? cables.map((c) => [c.id, r === 0 ? exitOf(c).x : rows[r - 1]!.ends.find(([id]) => id === c.id)![1]] as const) : [])));
    const taken: number[] = [];
    const isFree = (x: number, id: string) => taken.every((t) => Math.abs(t - x) >= near) && [...from].every(([other, f]) => other === id || Math.abs(f - x) >= near);
    const free = (ideal: number, lo: number, hi: number, id: string) => {
      // Straight down is best, if it's right above.
      const above = from.get(id)!;
      if (above >= lo && above <= hi && isFree(above, id)) return above;
      for (let off = 0; off <= hi - lo; off += 1) for (const x of [ideal + off, ideal - off]) if (x >= lo && x <= hi && isFree(x, id)) return x;
      return ideal;
    };
    const ends: Row["ends"] = [];
    const take = (id: string, x: number, fixed = false) => {
      // Less than a pixel off is a bend that only looks like a mistake.
      const at = !fixed && Math.abs(x - from.get(id)!) < 1 ? from.get(id)! : x;
      taken.push(at);
      ends.push([id, at]);
    };
    const boxes: Row["boxes"] = [];
    own.forEach(({ neighbor, cables, face, width: boxWidth }, at) => {
      let x = xs[at]!;
      const cellOf = (c: Cable) => face?.cells.find((cell) => cell.name === c.toPort);
      const lowerOf = (c: Cable) => {
        const cell = cellOf(c);
        return cell && !cell.above ? cell.x + cell.width + sizes.cellGap / 2 : undefined;
      };
      // The way to a port in its lower row can't move, so the whole box does.
      const lower = cables.flatMap((c) => lowerOf(c) ?? []);
      if (lower.length > 0) {
        const before = boxes.at(-1);
        const [least, most] = [before ? before.x + before.width + 2 * near : 0, at + 1 < own.length ? xs[at + 1]! - 2 * near - boxWidth : Infinity];
        const shifts = Array.from({ length: 2 * sizes.gap }, (_, i) => (i % 2 === 0 ? i / 2 : -(i + 1) / 2));
        x += shifts.find((by) => x + by >= least && x + by <= most && cables.every((c) => lowerOf(c) === undefined || isFree(x + by + lowerOf(c)!, c.id))) ?? 0;
      }
      boxes.push({ neighbor, x, width: boxWidth, cells: face?.cells ?? [] });
      // Those that have no choice come first.
      for (const c of cables) if (lowerOf(c) !== undefined) take(c.id, x + lowerOf(c)!, true);
      cables.forEach((c, i) => {
        const cell = cellOf(c);
        if (lowerOf(c) !== undefined) return;
        if (cell) return take(c.id, free(x + cell.x + cell.width / 2, x + cell.x + 2, x + cell.x + cell.width - 2, c.id));
        // They arrive in the order in which they left.
        const part = (boxWidth - 20) / cables.length;
        take(c.id, free(x + 10 + part * (i + 0.5), x + 10 + part * i, x + 10 + part * (i + 1), c.id));
      });
      const passing = past[at]!;
      // They stay in their order, so each takes the first place that nothing else comes down on.
      const end = x + boxWidth + room(passing.length);
      let next = x + boxWidth + 2 * near;
      passing.forEach((c, i) => {
        const last = end - near * (passing.length - i);
        while (next < last && !isFree(next, c.id)) next++;
        take(c.id, next);
        next += near;
      });
    });
    rows.push({ boxes, ends });
    widest = Math.max(widest, ...boxes.map((b) => b.x + b.width), ...ends.map(([, x]) => x + near));
  }
  return { rows, width: widest };
}
