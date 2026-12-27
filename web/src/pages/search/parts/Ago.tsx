import { dayWords, momentWords } from "../../../parts/dates";

const steps: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 86_400],
  ["month", 30 * 86_400],
  ["day", 86_400],
  ["hour", 3_600],
  ["minute", 60],
];

const relative = new Intl.RelativeTimeFormat("en");
const absolute = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" });

export function ago(date: Date, now = Date.now()): string {
  const seconds = Math.round((now - date.getTime()) / 1000);
  const step = steps.find(([, length]) => Math.abs(seconds) >= length);
  // A clock that's a few seconds ahead is nothing to mention, and a day ahead is.
  return step ? relative.format(-Math.trunc(seconds / step[1]), step[0]) : "just now";
}

const lengths = new Map(steps.map(([unit]) => [unit, new Intl.NumberFormat("en", { style: "unit", unit, unitDisplay: "long" })]));

/** The same as a length of time: "9 days". */
export function forHowLong(since: Date, now = Date.now()): string {
  const seconds = Math.round((now - since.getTime()) / 1000);
  const [unit, length] = steps.find(([, length]) => seconds >= length) ?? steps.at(-1)!;
  return lengths.get(unit)!.format(Math.max(1, Math.trunc(seconds / length)));
}

const clock = new Intl.DateTimeFormat("en", { timeStyle: "short" });

/** As short as it can be: the time if it was today, and otherwise the day. */
export function shortTime(at: Date, now = new Date()): string {
  return at.toDateString() === now.toDateString() ? clock.format(at) : dayWords(at, now);
}

/** The time of day, for what's at most hours away. */
export function clockTime(at: Date): string {
  return clock.format(at);
}

/** How long ago something was, or other words for that, with the exact time on hover. */
export function Ago({ date, words = ago(date) }: { date: Date; words?: string }) {
  const exact = absolute.format(date);
  return (
    <time dateTime={date.toISOString()} title={exact}>
      {words}
    </time>
  );
}

/** An exact time, for histories. */
export function At({ date }: { date: Date }) {
  return <time dateTime={date.toISOString()}>{momentWords(date)}</time>;
}
