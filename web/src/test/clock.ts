// The sample is some minutes and hours old, counted from now, and the pages say "Today" and "Yesterday". Shortly after
// midnight that's something else than at noon, so the tests begin at the same time of day whenever they run. The clock goes
// on from there as usual. To try another time:
//
//	PANOPTES_TEST_CLOCK=00:01 TZ=America/New_York pnpm vitest run

const { process } = globalThis as unknown as { process: { env: Record<string, string | undefined> } };
/** The hour and the minute. */
export const start = (process.env.PANOPTES_TEST_CLOCK ?? "14:30").split(":").map(Number) as [number, number];
const Real = globalThis.Date;
const real = Real.now;
const ahead = new Real().setHours(...start, 0, 0) - real();
// In its own place, so that a test that puts another time there means just that one, and not this much later.
Real.now = () => real() + ahead;

// What it makes are ordinary dates, so whoever asks whether something is one gets the right answer.
globalThis.Date = new Proxy(Real, {
  construct: (date, given, as) => Reflect.construct(date, given.length > 0 ? given : [date.now()], as) as object,
  apply: (date) => new date(date.now()).toString(),
});
