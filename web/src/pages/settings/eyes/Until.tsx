import { momentWords } from "../../../parts/dates";

const time = new Intl.DateTimeFormat("en", { timeStyle: "short" });

/** A time that's still to come. Today's have no date. */
export function Until({ date }: { date: Date }) {
  const today = date.toDateString() === new Date().toDateString();
  return <time dateTime={date.toISOString()}>{today ? time.format(date) : momentWords(date)}</time>;
}
