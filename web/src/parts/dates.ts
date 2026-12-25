// Dates in words. This year goes without saying, and any other one is there.

const formats = new Map<string, Intl.DateTimeFormat>();

function write(date: Date, now: Date, options: Intl.DateTimeFormatOptions): string {
  const yearOf = (at: Date) => (options.timeZone === "UTC" ? at.getUTCFullYear() : at.getFullYear());
  const all: Intl.DateTimeFormatOptions = { ...options, month: "long", day: "numeric", ...(yearOf(date) !== yearOf(now) && { year: "numeric" }) };
  const key = JSON.stringify(all);
  const format = formats.get(key) ?? new Intl.DateTimeFormat("en", all);
  formats.set(key, format);
  return format.format(date);
}

/** A day, such as November 30. */
export const dayWords = (date: Date, now = new Date()): string => write(date, now, {});

const clock = new Intl.DateTimeFormat("en", { timeStyle: "short" });

/** When something was, for the end of a sentence: "at 1:40 PM", "yesterday at 1:40 PM" or "on December 13". */
export function whenWords(date: Date, now = new Date()): string {
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (date.toDateString() === now.toDateString()) return `at ${clock.format(date)}`;
  if (date.toDateString() === yesterday.toDateString()) return `yesterday at ${clock.format(date)}`;
  return `on ${dayWords(date, now)}`;
}

/** The same for days that the server counts, which are in UTC. */
export const utcDayWords = (date: Date, now = new Date()): string => write(date, now, { timeZone: "UTC" });

/** A day and the time, such as November 30 at 3:42 PM. */
export const momentWords = (date: Date, now = new Date()): string => write(date, now, { hour: "numeric", minute: "2-digit" });
