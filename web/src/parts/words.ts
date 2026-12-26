// Numbers and times, the way a sentence has them.

const unit = (name: string) => {
  const format = new Intl.NumberFormat("en", { style: "unit", unit: name, unitDisplay: "long", maximumFractionDigits: 1 });
  return (n: number) => format.format(n);
};
const units = { second: unit("second"), minute: unit("minute"), hour: unit("hour"), day: unit("day") };

/** A length of time, rounded to what matters: "about 17 minutes" is said as "17 minutes". */
export function duration(seconds: number): string {
  if (seconds < 90) return units.second(Math.ceil(seconds));
  if (seconds < 90 * 60) return units.minute(Math.round(seconds / 60));
  if (seconds < 36 * 3600) return units.hour(Math.round(seconds / 3600));
  return units.day(Math.round(seconds / 86_400));
}

const weekdayFormat = new Intl.DateTimeFormat("en", { weekday: "long" });
const monthDayFormat = new Intl.DateTimeFormat("en", { month: "long", day: "numeric" });

/** A day: "Tuesday" if it's less than a week away, and otherwise "March 3". */
export function dayLabel(date: Date): string {
  const days = Math.abs(date.getTime() - Date.now()) / 86_400_000;
  return days < 6.5 ? weekdayFormat.format(date) : monthDayFormat.format(date);
}

/** How often something happens. 0 minutes means that it doesn't. */
export function every(minutes: number): string {
  if (minutes === 0) return "never";
  for (const [length, name] of [[1440, "day"], [60, "hour"], [1, "minute"]] as const) {
    if (minutes === length) return `every ${name}`;
    if (minutes % length === 0) return `every ${units[name](minutes / length)}`;
  }
  return `every ${units.minute(minutes)}`;
}

const byteUnits = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"];

export function bytes(n: number): string {
  const step = Math.min(byteUnits.length - 1, n > 0 ? Math.floor(Math.log10(n) / 3) : 0);
  return new Intl.NumberFormat("en", { style: "unit", unit: byteUnits[step], maximumSignificantDigits: 3 }).format(n / 1000 ** step);
}

const speeds: [size: number, unit: string][] = [[1e9, "Gbit/s"], [1e6, "Mbit/s"], [1e3, "kbit/s"], [1, "bit/s"]];

/** How fast a port is, such as "2.5 Gbit/s". */
export function speed(bitsPerSecond: number): string {
  const [size, unit] = speeds.find(([size]) => bitsPerSecond >= size) ?? [1, "bit/s"];
  return `${(bitsPerSecond / size).toLocaleString("en", { maximumFractionDigits: 1 })} ${unit}`;
}

/** Something counted, such as "1 range" or "3 ranges". */
export function counted(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
}

/** Starts a phrase with a capital letter, unless it's a name like mDNS. */
export function capital(text: string): string {
  if (/^[a-z][A-Z]/.test(text)) return text;
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const lists = new Intl.ListFormat("en");
export const list = (items: string[]) => lists.format(items);

const choices = new Intl.ListFormat("en", { type: "disjunction" });
/** One of these, such as "Guests or Lab". */
export const either = (items: string[]) => choices.format(items);

/** What to call something that may have no name. Its ID means nothing to people, so it's never shown. */
export const called = ({ name }: { name?: string }, what = "device"): string => name || `${/^[aeiou]/.test(what) ? "an" : "a"} ${what} without a name`;
