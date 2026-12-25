import { dayWords } from "../../../parts/dates";
import type { Certificate } from "../data/types";

const day = 86_400_000;

/** A certificate that has less than this left is worth pointing out. */
export const expiresSoon = 30 * day;

const relative = new Intl.RelativeTimeFormat("en");

/** Whether it has expired, or will soon. */
export function isExpiring({ expired, expires }: Certificate, now = Date.now()): boolean {
  return expired || (expires !== undefined && expires.getTime() - now < expiresSoon);
}

/** When a certificate stops being good, as a sentence: in days if that's soon, or else by date. */
export function expiry({ expired, expires }: Certificate, now = Date.now()): string {
  if (!expires) return expired ? "It has expired." : "";
  // The last date that a certificate can have means that it has no end.
  if (expires.getUTCFullYear() >= 9999) return "It never expires.";
  const left = expires.getTime() - now;
  if (left <= -day) return `It expired ${relative.format(Math.ceil(left / day), "day")}.`;
  if (left <= 0) return "It has just expired.";
  if (left < day) return "It expires within a day.";
  if (left < 2 * expiresSoon) return `It expires ${relative.format(Math.floor(left / day), "day")}.`;
  return `It's good until ${dayWords(expires, new Date(now))}.`;
}
