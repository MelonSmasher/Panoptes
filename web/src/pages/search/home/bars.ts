import type { Mark, Part, RangeOccupancy } from "../data/occupancy";

/** Pixels: an address in use without an open port, and the tallest one, which twelve ports reach. */
const [low, high] = [10, 56];
const manyPorts = 12;

const sizeOf = ({ partPrefix }: Pick<RangeOccupancy, "partPrefix">) => 2 ** (32 - partPrefix);

export type Look = "used" | "marked" | "gone" | "free";

export function look({ inUse, isNew, wrong, gone }: Part): Look {
  if (isNew + wrong > 0) return "marked";
  return inUse > 0 ? "used" : gone > 0 ? "gone" : "free";
}

/**
 * How tall a bar is. It's the same scale for every range: open ports for an address, and how full
 * it is for a network.
 */
export function heightOf(range: Pick<RangeOccupancy, "partPrefix">, part: Part): number {
  const shape = look(part);
  if (shape === "free") return 0;
  if (shape === "gone") return low;
  const share = range.partPrefix === 32 ? Math.min(part.openPorts, manyPorts) / manyPorts : Math.min(1, part.inUse / sizeOf(range));
  return Math.round(low + share * (high - low));
}

/** Nobody is looking, so nobody knows whether what was in use still is. Then its bar is hollow. */
export const wasUsed = ({ notWatched }: Pick<RangeOccupancy, "notWatched">, part: Part): boolean => notWatched !== undefined && look(part) === "used";

/** Pixels: a bar in a small range, where it could be as wide as a hand, and one that has to be made out as red or hollow. */
const [widest, clear] = [12, 3];

/**
 * Where a bar is and how wide, in whole pixels. An address can have little more than one of them,
 * and a browser that rounds by itself makes some bars vanish.
 */
export function barAt(range: Pick<RangeOccupancy, "parts" | "notWatched">, i: number, width: number): { left: number; width: number } {
  const per = width / range.parts.length;
  const gap = per >= 3 ? 1 : 0;
  const [from, to] = [Math.round(i * per), Math.round((i + 1) * per) - gap];
  const least = look(range.parts[i]!) === "used" && !wasUsed(range, range.parts[i]!) ? 1 : clear;
  const wide = Math.max(least, Math.min(widest, to - from));
  return { left: Math.max(0, Math.min(Math.round((from + to - wide) / 2), Math.floor(width) - wide)), width: wide };
}

/** The nearest place with something in it, or undefined if the range is empty. */
export function nearest(parts: Part[], at: number): number | undefined {
  for (let far = 0; far < parts.length; far++) {
    for (const i of [at - far, at + far]) if (parts[i] && look(parts[i]) !== "free") return i;
  }
  return undefined;
}

/** The next one in a direction. It stays where it is at the end. */
export function step(parts: Part[], at: number, by: 1 | -1): number {
  for (let i = at + by; i >= 0 && i < parts.length; i += by) if (look(parts[i]!) !== "free") return i;
  return at;
}

export interface Label {
  text: string;
  /** The first and the last part that it's about. */
  from: number;
  to: number;
  /** Where it starts, in pixels. */
  left: number;
  /** How far above the strip's line it stands, in pixels. */
  bottom: number;
}

/** Roughly how wide a name is, in the size of the labels. */
export const widthOf = (text: string) => text.length * 6.9 + 4;
/** In pixels: how high a line of names is, and the least room below and beside one. */
export const nameHeight = 14;
const [below, beside] = [6, 8];

/** How high something that wide has to be above the line, so that it stands right on top of the bars there. */
export function clearOf(range: Pick<RangeOccupancy, "parts" | "partPrefix">, left: number, wide: number, width: number): number {
  const per = width / range.parts.length;
  const under = range.parts.slice(Math.max(0, Math.floor(left / per)), Math.ceil((left + wide) / per));
  return Math.max(0, ...under.map((part) => heightOf(range, part))) + below;
}

/**
 * Names right above the red bars. Neighbors share one. One that would touch another goes on top of
 * it, and if there's a name on top of that already, it joins the group to the left. None leaves the
 * strip.
 */
export function labels(range: Pick<RangeOccupancy, "parts" | "partPrefix" | "marks">, width: number): Label[] {
  const { marks, parts } = range;
  const groups: Mark[][] = [];
  for (const mark of marks.toSorted((a, b) => a.part - b.part)) {
    const last = groups.at(-1);
    if (last && mark.part - last.at(-1)!.part <= 2) last.push(mark);
    else groups.push([mark]);
  }
  for (;;) {
    const placed: Label[] = [];
    const tight = groups.findIndex((group) => {
      const label = labelOf(group, marks, parts.length, width);
      const wide = widthOf(label.text);
      const lowest = clearOf(range, label.left, wide, width);
      let bottom = lowest;
      const near = placed.filter((p) => p.left < label.left + wide + beside && label.left < p.left + widthOf(p.text) + beside);
      for (const other of near.toSorted((a, b) => a.bottom - b.bottom)) {
        if (bottom < other.bottom + nameHeight && other.bottom < bottom + nameHeight) bottom = other.bottom + nameHeight;
      }
      if (bottom > lowest + nameHeight) return true;
      placed.push({ ...label, bottom });
      return false;
    });
    if (tight < 1) return placed;
    groups.splice(tight - 1, 2, [...groups[tight - 1]!, ...groups[tight]!]);
  }
}

function labelOf(group: Mark[], marks: Mark[], parts: number, width: number): Omit<Label, "bottom"> {
  const [from, to] = [group[0]!.part, group.at(-1)!.part];
  // The worst one gives the group its name.
  const first = marks.find((m) => group.includes(m))!;
  const more = group.length > 1 ? ` and ${group.length - 1} more` : "";
  const name = first.device.name || first.ip;
  const letters = Math.max(1, Math.floor((width - 4) / 6.9) - more.length - 1);
  const text = (name.length > letters ? `${name.slice(0, letters)}…` : name) + more;
  const middle = (((from + to + 1) / 2) * width) / parts;
  return { text, from, to, left: Math.max(0, Math.min(middle - widthOf(text) / 2, width - widthOf(text))) };
}

/** What the strip shows, in words. */
export function inWords({ cidr, inUse, isNew, wrong, gone, notWatched }: RangeOccupancy): string {
  const length = Number(cidr.split("/")[1]);
  const all = cidr.includes(":") ? "" : ` of ${(length >= 31 ? 2 ** (32 - length) : 2 ** (32 - length) - 2).toLocaleString("en")}`;
  // Somebody else can have moved in since, and anybody can have left.
  return [`${inUse.toLocaleString("en")}${all} in use${notWatched ? " when somebody last looked" : ""}`, isNew > 0 && `${isNew.toLocaleString("en")} new in 24 hours`, wrong > 0 && `${wrong.toLocaleString("en")} wrong`, gone > 0 && `${gone.toLocaleString("en")} not seen lately`]
    .filter(Boolean)
    .join(", ");
}
