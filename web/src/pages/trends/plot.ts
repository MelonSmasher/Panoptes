import { ticks } from "../search/report/values";
import type { Day, Line } from "./data/types";
import { inPart, longDay, partly } from "./days";

export const known = (line?: Line): number[] => line?.devices.filter((n) => n !== undefined) ?? [];

/** The top of a scale that starts at 0 and has room for these lines. */
export const topOf = (...lines: (Line | undefined)[]): number => ticks(Math.max(0, ...lines.flatMap(known))).at(-1) || 1;

const number = new Intl.NumberFormat("en", { maximumFractionDigits: 1 });
const spread = (line: Line) =>
  `between ${Math.min(...known(line))} and ${Math.max(...known(line))}${line.average === undefined ? "" : `, ${number.format(line.average)} on average`}`;

/** What a line shows, for whoever can't see it. */
export function summary(line: Line, days: Day[], before?: Line): string {
  const last = line.devices.findLastIndex((n) => n !== undefined);
  const now = last < 0 ? "nobody has counted" : `${line.devices[last]} on ${longDay(days[last]!.day)}${inPart(days[last]!) ? `, ${partly(days[last]!.day)}` : ""}, ${spread(line)}`;
  if (!before) return now;
  return `${now}. In the time before, ${known(before).length > 0 ? spread(before) : "nobody has counted"}`;
}
