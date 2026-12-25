import { visible } from "../../../text/untrusted";
import type { BreakdownRow } from "../data/types";

const hour = 3_600_000;
const day = 24 * hour;

const clock = new Intl.DateTimeFormat("en", { month: "short", day: "numeric", hour: "numeric", timeZone: "UTC" });
const minutes = new Intl.DateTimeFormat("en", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "UTC" });
const date = new Intl.DateTimeFormat("en", { month: "short", day: "numeric", timeZone: "UTC" });
const month = new Intl.DateTimeFormat("en", { month: "short", year: "numeric", timeZone: "UTC" });
const year = new Intl.DateTimeFormat("en", { year: "numeric", timeZone: "UTC" });

type Row = Pick<BreakdownRow, "value" | "until">;

/** Whether a stretch of time has no start or no end, and so stands for any length. */
export const isOpen = ({ value, until }: Row): boolean => value === "" || until === "";

const lengthOf = ({ value, until }: Row) => Date.parse(until ?? "") - Date.parse(value);

/** What to call one of the values, with anything in it made visible. A time is said as its start. */
export function nameOf(rows: readonly Row[], i: number, time: boolean): string {
  const row = rows[i]!;
  if (!time) return visible(row.value);
  // They're all of the same length, apart from the open ones.
  const length = [row, ...rows].filter((r) => !isOpen(r)).map(lengthOf).find((n) => n > 0);
  if (length === undefined && isOpen(row)) return stretchOf(row);
  const format = length === undefined ? date : length < hour ? minutes : length < day ? clock : length < 27 * day ? date : length < 360 * day ? month : year;
  if (isOpen(row)) return open(row, format);
  const start = Date.parse(row.value);
  return Number.isNaN(start) ? visible(row.value) : format.format(start);
}

const whole = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeZone: "UTC" });
const wholeClock = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

const open = ({ value, until }: Row, format: Intl.DateTimeFormat) => (value ? `From ${format.format(Date.parse(value))}` : `Before ${format.format(Date.parse(until!))}`);

/** The stretch that a time stands for, from its start to its end. */
export function stretchOf(row: Row): string {
  const start = Date.parse(row.value);
  if (row.until && row.value === "") return open(row, Date.parse(row.until) % day === 0 ? whole : wholeClock);
  if (Number.isNaN(start)) return visible(row.value);
  if (!row.until) return `From ${(start % day === 0 ? whole : wholeClock).format(start)}`;
  const length = lengthOf(row);
  const format = length < day ? wholeClock : whole;
  return length === day ? whole.format(start) : `${format.format(start)} to ${format.format(start + length)}`;
}

/** Round numbers for an axis that reaches up to at least the most. There are at most five. */
export function ticks(most: number): number[] {
  if (most <= 0) return [0];
  const rough = most / 4;
  const power = 10 ** Math.floor(Math.log10(rough));
  const step = Math.max(1, [1, 2, 5, 10].map((n) => n * power).find((n) => n >= rough)!);
  const out = [0];
  while (out.at(-1)! < most) out.push(out.at(-1)! + step);
  return out;
}
