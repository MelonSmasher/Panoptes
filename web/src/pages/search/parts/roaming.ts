import type { Move } from "../data/network";
import type { Named, TimelineEntry } from "../data/types";
import { isSame } from "./ports";

/** Several moves between access points on one day, the latest first. */
export interface Roaming {
  kind: "roaming";
  at: Date;
  moves: { at: Date; move: Move }[];
  /** The access points, the one where it ended up last. */
  points: Named[];
  /** There can be more of them that day, which haven't been loaded. */
  more: boolean;
}

type Moved = Extract<TimelineEntry, { move: Move }>;

const roams = (entry: TimelineEntry): entry is Moved & { move: { fromPoint: Named; toPoint: Named } } =>
  entry.kind === "moved" && entry.move.roamed && entry.move.fromPoint !== undefined && entry.move.toPoint !== undefined && !isSame(entry.move.fromPoint, entry.move.toPoint);

/**
 * Makes one entry of all the moves between access points on a day, where the last of them was. That a device
 * was on one of them for the first time goes without saying then. Entries come latest first, and more says that there
 * are earlier ones to load.
 */
export function sumUp(entries: TimelineEntry[], more: boolean): (TimelineEntry | Roaming)[] {
  const days = Map.groupBy(entries.filter(roams), (e) => e.at.toDateString());
  const lastDay = entries.at(-1)?.at.toDateString();
  const arrivals = new Set(entries.filter((e) => roams(e)).map((e) => `${e.at.getTime()} ${place((e as Moved).move)}`));
  return entries.flatMap((entry): (TimelineEntry | Roaming)[] => {
    if (entry.kind === "new_on_port" && arrivals.has(`${entry.at.getTime()} ${place(entry.move)}`)) return [];
    if (!roams(entry)) return [entry];
    const day = entry.at.toDateString();
    const moves = days.get(day)!;
    if (moves.length === 1) return [entry];
    if (moves[0] !== entry) return [];
    const points: Named[] = [];
    for (const { move } of moves) {
      for (const point of [move.toPoint, move.fromPoint]) if (!points.some((p) => isSame(p, point))) points.push(point);
    }
    return [{ kind: "roaming", at: entry.at, moves: moves.map(({ at, move }) => ({ at, move })), points: points.reverse(), more: more && day === lastDay }];
  });
}

const place = ({ to }: Move) => `${to?.device.id} ${to?.port}`;
