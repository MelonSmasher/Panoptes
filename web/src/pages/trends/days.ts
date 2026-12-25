import { utcDayWords } from "../../parts/dates";
import type { Day } from "./data/types";

const day = 86_400_000;

/** The day that it is, in UTC as the server counts them. */
export const today = (now = Date.now()): string => new Date(now).toISOString().slice(0, 10);

export const addDays = (from: string, n: number): string => new Date(Date.parse(from) + n * day).toISOString().slice(0, 10);

const short = new Intl.DateTimeFormat("en", { month: "short", day: "numeric", timeZone: "UTC" });

export const shortDay = (name: string): string => short.format(Date.parse(name));
export const longDay = (name: string): string => utcDayWords(new Date(name));

/** Counted, but not to its end: because it isn't over yet, or because the server stopped. */
export const inPart = ({ counted, complete }: Pick<Day, "counted" | "complete">): boolean => counted !== undefined && !complete;

/** What to say about a day like that. */
export const partly = (name: string): string => (name >= today() ? "so far" : "counted in part");

/** Why there's no number for a day. Before the first one, nobody had started to count this. */
export function unknown({ day, counted }: Pick<Day, "day" | "counted">, firstDay: string): string {
  if (day < firstDay) return "Not counted yet";
  return counted ? "Not listed" : "Nobody counted";
}
