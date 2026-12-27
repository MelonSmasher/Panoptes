import { useMemo } from "react";
import "./face.css";

export interface FacePort {
  name: string;
  /** Something is plugged in. */
  used: boolean;
  /** What's in it is new or wrong. The words next to it say which. */
  marked?: boolean;
  /** It would be cut off, so what's marked is hollow too. */
  off?: boolean;
}

/** What there is to see of a switch from the front, in its own order. */
export interface Front {
  ports: FacePort[];
  /** The few wider ones at the right end that lead to other switches. */
  uplinks: FacePort[];
}

interface Props {
  front: Front;
  /** The port that's meant. It gets a pointer, and the others step back. */
  chosen?: string;
  /** Small is for a line in a list, medium for a list of switches, and large for a page about it. */
  size?: keyof typeof faceSizes;
}

export const faceSizes = { small: { width: 5, height: 7, gap: 1 }, medium: { width: 13, height: 13, gap: 2 }, large: { width: 11, height: 15, gap: 2 } };

/** Two rows of 24 are as wide as a switch gets. The next ones go below, as on the box itself. */
const bank = 48;
const block = 12;
const pointer = 7;

export interface Cell extends FacePort {
  x: number;
  y: number;
  width: number;
  /** It's in the upper row of its two. */
  above: boolean;
}

/** A corner is cut off, as on every plate with something new or wrong in it, for whoever doesn't see the red. */
function cut({ x, y, width }: { x: number; y: number; width: number }, height: number): string {
  const corner = Math.min(6, Math.ceil(Math.min(width, height) * 0.45));
  return `M${x} ${y}h${width - corner}l${corner} ${corner}v${height - corner}h${-width}z`;
}

/** Puts the ports in two rows, odd ones above, with a gap after every twelve, and the uplinks at the end. */
export function layOutFace({ ports, uplinks }: Front, { width, height, gap }: { width: number; height: number; gap: number }): { cells: Cell[]; width: number; height: number } {
  const wide = Math.max(2, gap * 2);
  const row = height + gap;
  const cells = ports.map((port, i): Cell => {
    const at = i % bank;
    return { ...port, x: Math.floor(at / 2) * (width + gap) + Math.floor(at / block) * wide, y: Math.floor(i / bank) * (2 * row + wide) + (i % 2) * row, width, above: i % 2 === 0 };
  });
  const end = Math.max(0, ...cells.map((c) => c.x + c.width));
  const top = Math.max(0, Math.floor((ports.length - 1) / bank)) * (2 * row + wide);
  const uplink = Math.round(width * 1.5);
  const start = ports.length > 0 ? end + gap + wide : 0;
  uplinks.forEach((port, i) => cells.push({ ...port, x: start + Math.floor(i / 2) * (uplink + gap), y: top + (i % 2) * row, width: uplink, above: i % 2 === 0 }));
  return { cells, width: Math.max(0, ...cells.map((c) => c.x + c.width)), height: cells.length > 0 ? top + 2 * row - gap : 0 };
}

/**
 * A switch from the front. A port is solid if something is plugged in, and hollow if not. Say in
 * words next to it which port is meant.
 */
export function Face({ front, chosen, size = "small" }: Props) {
  const { height: tall } = faceSizes[size];
  const { cells, width, height } = useMemo(() => layOutFace(front, faceSizes[size]), [front, size]);
  if (cells.length === 0) return null;
  const mine = cells.find((c) => c.name === chosen);
  // There's room for the pointer on both sides of the two rows that it's in, so that faces in a list
  // don't hop from line to line.
  const first = mine && (mine.above ? mine.y : mine.y - tall - faceSizes[size].gap);
  const down = (y: number) => (first === undefined || y < first ? 0 : y > first + tall + faceSizes[size].gap ? 2 * pointer : pointer);
  const middle = mine ? Math.min(Math.max(mine.x + mine.width / 2, 5), width - 5) : 0;
  const total = height + (mine ? 2 * pointer : 0);
  return (
    <svg className={`face face--${size}`} viewBox={`0 0 ${width} ${total}`} width={width} height={total} aria-hidden="true">
      {cells.map((c) =>
        c.marked ? (
          <path key={c.name} className={c.off ? "face__marked face__marked--off" : "face__marked"} d={c.off ? cut({ ...c, x: c.x + 0.5, y: c.y + down(c.y) + 0.5, width: c.width - 1 }, tall - 1) : cut({ ...c, y: c.y + down(c.y) }, tall)} />
        ) : c.used || c === mine ? (
          <rect key={c.name} className={c === mine ? "face__chosen" : "face__used"} x={c.x} y={c.y + down(c.y)} width={c.width} height={tall} />
        ) : (
          <rect key={c.name} className="face__free" x={c.x + 0.5} y={c.y + down(c.y) + 0.5} width={c.width - 1} height={tall - 1} />
        ),
      )}
      {mine && <path className="face__chosen" d={mine.above ? `M${middle - 5} ${mine.y + down(mine.y) - pointer}h10l-5 6z` : `M${middle - 5} ${mine.y + down(mine.y) + tall + pointer}h10l-5-6z`} />}
    </svg>
  );
}

const mostUplinks = 8;

/** Everything before the last number in a port's name, which its neighbors on the box share. */
const unitOf = (name: string): string => /^(.*?)\d+$/.exec(name)?.[1] ?? "";
/** Which switch of a stack a port is on, as in Gi2/0/14 or 2:14. The group prefix alone (2:) works too. */
export const memberOf = (name: string): string => /^(\d+):\d*$/.exec(name)?.[1] ?? /\d+(?=\/)/.exec(name)?.[0] ?? "";

/** What to draw of a switch: of several in a stack, it's the one with the chosen port. */
export function frontOf(ports: { name: string; physical: boolean; attachedCount: number; status: string }[], chosen?: string): Front {
  const units = [...Map.groupBy(ports.filter((p) => p.physical), (p) => unitOf(p.name))];
  const large = units.toSorted(([, a], [, b]) => b.length - a.length);
  const inStack = chosen === undefined ? large : large.filter(([unit]) => memberOf(unit) === memberOf(chosen));
  const [main] = inStack.length > 0 ? inStack : large;
  if (!main) return { ports: [], uplinks: [] };
  const face = ({ name, attachedCount, status }: (typeof ports)[number]): FacePort => ({ name, used: attachedCount > 0 || status === "up" });
  const others = units.filter(([unit, some]) => unit !== main[0] && memberOf(unit) === memberOf(main[0]) && some.length < main[1].length);
  return { ports: main[1].map(face), uplinks: others.flatMap(([, some]) => some.map(face)).slice(0, mostUplinks) };
}

/** Every switch of a stack, or every card of a chassis, in order. One that stands alone is the only one. */
export function frontsOf(ports: Parameters<typeof frontOf>[0]): Front[] {
  const members = Map.groupBy(ports.filter((p) => p.physical), (p) => memberOf(p.name));
  return [...members.values()].map((own) => frontOf(own)).filter((front) => front.ports.length + front.uplinks.length > 0);
}

/** The last number in a port's name, which is what's printed next to the socket. One without a number, such as Management, has none. */
export const socketOf = (port: string): string => /\d+$/.exec(port)?.[0] ?? "";
