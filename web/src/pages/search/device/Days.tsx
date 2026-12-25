import { useQuery } from "@tanstack/react-query";
import { counted } from "../../../parts/words";
import { useSearchApi } from "../data/context";
import type { DayState, DeviceDays } from "../data/occupancy";
import { daysQuery } from "../data/queries";
import type { Device } from "../data/types";

interface Run {
  state: DayState;
  from: number;
  days: number;
}

/** Days in a row with the same to say. */
export function runsOf(days: DayState[]): Run[] {
  const runs: Run[] = [];
  days.forEach((state, i) => {
    const last = runs.at(-1);
    if (last?.state === state) last.days++;
    else runs.push({ state, from: i, days: 1 });
  });
  return runs;
}

const day = 86_400_000;
const date = new Intl.DateTimeFormat("en", { month: "long", day: "numeric", timeZone: "UTC" });
const month = new Intl.DateTimeFormat("en", { month: "long", timeZone: "UTC" });

/**
 * What stands out about these days in a few words, and at which of them it is. Since when it hasn't been seen any more isn't
 * in here: the line above says that, to the hour and for longer than these days.
 */
export function gapOf({ from, days }: DeviceDays): { text: string; at?: number } {
  const seen = days.filter((d) => d === "seen").length;
  const until = days.lastIndexOf("seen");
  const gaps = runsOf(days).filter((r) => r.state === "not_seen" && r.from < until);
  const [longest] = gaps.toSorted((a, b) => b.days - a.days || b.from - a.from);
  if (!days.some((d) => d !== "unknown")) return { text: "Nobody has kept count yet" };
  if (!longest) return { text: "" };
  // A laptop that goes home every weekend isn't worth a date.
  if (gaps.length > 3 && longest.days <= 3) return { text: `Seen on ${counted(seen, "day")}` };
  return { text: `Not seen for ${counted(longest.days, "day")} in ${month.format(Date.parse(from) + longest.from * day)}`, at: longest.from + longest.days / 2 };
}

/** If nobody was looking for it after it was last seen, nobody can say of those days that it was away. */
export const withoutLookers = ({ from, days }: DeviceDays, lastSeen: Date): DayState[] => days.map((d, i) => (d === "not_seen" && Date.parse(from) + i * day > lastSeen.getTime() ? "unknown" : d));

/** On which of the last 90 days the device was seen: solid for those, and hollow for the others. */
export function Days({ device: { id, lastSeen, notWatched, unwatchedBy } }: { device: Pick<Device, "id" | "lastSeen" | "notWatched" | "unwatchedBy"> }) {
  const { data: found } = useQuery(daysQuery(useSearchApi(), id));
  if (!found) return null;
  const data = notWatched || unwatchedBy.length > 0 ? { ...found, days: withoutLookers(found, lastSeen) } : found;
  const count = (state: DayState) => data.days.filter((d) => d === state).length;
  const gap = gapOf(data);
  const [seen, unknown] = [count("seen"), count("unknown")];
  return (
    <div className="days">
      <div className="days__band" role="img" aria-label={`Seen on ${seen} of the last ${data.days.length} days${unknown > 0 ? `. For ${unknown} of them, nobody can say` : ""}`}>
        {runsOf(data.days).map((run) => (
          <i key={run.from} className={`days__${run.state}`} style={{ flexGrow: run.days }} />
        ))}
      </div>
      <p className="days__ends quiet" aria-hidden="true">
        <span>{date.format(Date.parse(data.from))}</span>
        {gap.text && <span style={gap.at === undefined ? undefined : { left: `${Math.min(85, Math.max(15, (100 * gap.at) / data.days.length))}%` }}>{gap.text}</span>}
        <span>Today</span>
      </p>
    </div>
  );
}
