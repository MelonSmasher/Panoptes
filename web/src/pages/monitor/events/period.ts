import type { Steps } from "../data/types";

/** Which time the page is about, and into which parts it's divided for the bars. */
export interface Period {
  /** Its name in the page's address. The one without a name is there when nothing is chosen. */
  value: string;
  /** What it's called in the list to choose from. */
  name: string;
  /** What it's called after a number of events. */
  words: string;
  /** Bars from one label to the next. */
  labelEvery: number;
}

export const periods: Period[] = [
  { value: "", name: "Ever", words: "since midnight", labelEvery: 3 },
  { value: "1h", name: "In the last hour", words: "in the last hour", labelEvery: 3 },
  { value: "24h", name: "In the last 24 hours", words: "in the last 24 hours", labelEvery: 3 },
  { value: "yesterday", name: "Yesterday", words: "yesterday", labelEvery: 3 },
  { value: "7d", name: "In the last 7 days", words: "in the last 7 days", labelEvery: 1 },
  { value: "30d", name: "In the last 30 days", words: "in the last 30 days", labelEvery: 5 },
];

const minute = 60;
const hour = 60 * minute;
const day = 24 * hour;

const midnight = (now: Date, days = 0) => new Date(now.getFullYear(), now.getMonth(), now.getDate() + days);
const secondsBetween = (a: Date, b: Date) => Math.round((b.getTime() - a.getTime()) / 1000);
/** The last full step before a moment, such as the last full hour. */
const floor = (now: Date, seconds: number) => {
  const start = midnight(now);
  return new Date(start.getTime() + Math.floor(secondsBetween(start, now) / seconds) * seconds * 1000);
};
const before = (at: Date, seconds: number) => new Date(at.getTime() - seconds * 1000);

/**
 * The time of a period, in steps. A day has 23 or 25 hours when the clocks change, so hours are
 * counted from midnight to midnight.
 */
export function stepsOf(period: string, now: Date): Steps {
  const hoursOf = (from: Date, until: Date): Steps => ({ from, seconds: hour, count: Math.round(secondsBetween(from, until) / hour) });
  switch (period) {
    case "1h":
      return { from: before(floor(now, 5 * minute), hour), seconds: 5 * minute, count: 13 };
    case "24h":
      return { from: before(floor(now, hour), day), seconds: hour, count: 25 };
    case "yesterday":
      return hoursOf(midnight(now, -1), midnight(now));
    case "7d":
      return { from: before(midnight(now), 6 * day), seconds: day, count: 7 };
    case "30d":
      return { from: before(midnight(now), 29 * day), seconds: day, count: 30 };
  }
  return hoursOf(midnight(now), midnight(now, 1));
}

/** What the list below shows: everything if nothing is chosen, and otherwise what's counted. */
export function limitsOf(period: string, now: Date): { from?: Date; until?: Date } {
  if (!periods.some((p) => p.value === period) || period === "") return {};
  const { from } = stepsOf(period, now);
  return period === "yesterday" ? { from, until: midnight(now) } : { from };
}

const clock = new Intl.DateTimeFormat("en", { hour: "numeric" });
const exactClock = new Intl.DateTimeFormat("en", { timeStyle: "short" });
const weekday = new Intl.DateTimeFormat("en", { weekday: "short" });
const date = new Intl.DateTimeFormat("en", { month: "short", day: "numeric" });

/** What a step is called: the hour, the minute, or the day that it starts with. */
export function nameOf({ from, seconds, count }: Steps, step: number): string {
  const at = new Date(from.getTime() + step * seconds * 1000);
  // On the day that the clocks change, a step of a day can start an hour before midnight.
  if (seconds === day) return (count > 7 ? date : weekday).format(new Date(at.getTime() + 12 * hour * 1000));
  return (seconds < hour ? exactClock : clock).format(at);
}

/** Which step a moment is in, or -1 if it's in none. */
export function stepAt({ from, seconds, count }: Steps, at: Date): number {
  const step = Math.floor((at.getTime() - from.getTime()) / 1000 / seconds);
  return step >= 0 && step < count ? step : -1;
}
