// The sample is some minutes and hours old, counted from now, and the pages say "3 minutes ago", "Today" and "December 13". On a busy
// machine, minutes can go by between a sample and the look at the page, and in January December has a year. So the clock stands still
// in the tests, always at the same moment, whenever and however slowly they run. A test in which time goes by moves the clock itself, with
// vi.spyOn(Date, "now") or vi.useFakeTimers. To try another moment, or only another time of that day:
//
//	PANOPTES_TEST_CLOCK=2027-01-01T00:01 TZ=America/New_York pnpm vitest run

const { process } = globalThis as unknown as { process: { env: Record<string, string | undefined> } };
const Real = globalThis.Date;
const given = process.env.PANOPTES_TEST_CLOCK ?? "14:30";
/** The moment, in local time. */
export const start = new Real(given.includes("T") ? given : `2026-12-28T${given}`).getTime();
if (Number.isNaN(start)) throw new Error(`PANOPTES_TEST_CLOCK is ${given}, and not like 14:30 or 2027-01-01T00:01`);
// In its own place, so that a test that puts another time there means just that one.
Real.now = () => start;

// What it makes are ordinary dates, so whoever asks whether something is one gets the right answer.
globalThis.Date = new Proxy(Real, {
  construct: (date, given, as) => Reflect.construct(date, given.length > 0 ? given : [date.now()], as) as object,
  apply: (date) => new date(date.now()).toString(),
});
