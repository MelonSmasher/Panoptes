// Times as logs write them. Every firewall has a way of its own, and somebody who has one of its lines in the
// clipboard shouldn't have to write it again.

const months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const month = `(${months.join("|")})[a-z]*`;
const clock = String.raw`(\d{1,2}):(\d{2})(?::(\d{2}))?(?:[.,]\d+)?`;
const zone = String.raw`(?:\s*(Z|UTC|GMT|[+-]\d{2}:?\d{2})(?![\w:]))?`;

type Parts = [year: string | undefined, month: number, day: string, hour: string, minute: string, second: string | undefined, zone: string | undefined];
const forms: [RegExp, (m: RegExpExecArray) => Parts][] = [
  // 2026-12-23T14:05:12Z, 2026/12/23 14:05:12
  [new RegExp(String.raw`(?<!\d)(\d{4})[-/](\d{2})[-/](\d{2})[T, ]+${clock}${zone}`, "i"), (m) => [m[1], Number(m[2]) - 1, m[3]!, m[4]!, m[5]!, m[6], m[7]]],
  // 23/Dec/2026:14:05:12 -0500
  [new RegExp(String.raw`(?<!\d)(\d{1,2})[/ -]${month}[/ -](\d{4})[: ,]+${clock}${zone}`, "i"), (m) => [m[3], indexOf(m[2]!), m[1]!, m[4]!, m[5]!, m[6], m[7]]],
  // Dec 23 14:05:12, Dec 23, 2026 14:05:12
  [new RegExp(String.raw`\b${month} +(\d{1,2})(?:,? +(\d{4}))?,? +${clock}${zone}`, "i"), (m) => [m[3], indexOf(m[1]!), m[2]!, m[4]!, m[5]!, m[6], m[7]]],
];
const indexOf = (name: string) => months.indexOf(name.toLowerCase().slice(0, 3));

/** Seconds since 1970, or milliseconds. */
const epoch = /(?<![\d.])(\d{10})(\d{3})?(?:\.\d+)?(?![\d.])/;

/**
 * The first time in a text, such as in a line of a log. One without a time zone is by the clock of whoever looks at it,
 * or in UTC. One without a year is the last one that has been.
 */
export function timeIn(text: string, utc = false, now = new Date()): Date | undefined {
  for (const [form, parts] of forms) {
    const m = form.exec(text);
    const at = m && read(parts(m), utc, now);
    if (at) return at;
  }
  const seconds = epoch.exec(text);
  return seconds ? new Date(Number(seconds[1]) * 1000 + Number(seconds[2] ?? 0)) : undefined;
}

function read([year, m, day, hour, minute, second, offset]: Parts, utc: boolean, now: Date): Date | undefined {
  if (m < 0 || m > 11 || Number(day) > 31 || Number(hour) > 23 || Number(minute) > 59 || Number(second ?? 0) > 60) return undefined;
  const rest = [m, Number(day), Number(hour), Number(minute), Number(second ?? 0)] as const;
  const of = (y: number): Date => {
    if (!offset && !utc) return new Date(y, ...rest);
    const [, sign, h, min] = /([+-])(\d{2}):?(\d{2})/.exec(offset ?? "") ?? [];
    return new Date(Date.UTC(y, ...rest) - (sign ? Number(`${sign}1`) * (Number(h) * 60 + Number(min)) * 60_000 : 0));
  };
  if (year) return of(Number(year));
  const thisYear = of(now.getFullYear());
  return thisYear.getTime() > now.getTime() + 86_400_000 ? of(now.getFullYear() - 1) : thisYear;
}

/** A time the way that the field shows it. */
export function forField(at: Date, utc: boolean): string {
  const two = (n: number) => String(n).padStart(2, "0");
  const [y, mo, d, h, mi, s] = utc
    ? [at.getUTCFullYear(), at.getUTCMonth(), at.getUTCDate(), at.getUTCHours(), at.getUTCMinutes(), at.getUTCSeconds()]
    : [at.getFullYear(), at.getMonth(), at.getDate(), at.getHours(), at.getMinutes(), at.getSeconds()];
  return `${String(y).padStart(4, "0")}-${two(mo + 1)}-${two(d)} ${two(h)}:${two(mi)}:${two(s)}`;
}
