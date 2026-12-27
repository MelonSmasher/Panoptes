import type { Event } from "../data/types";

/** The types that can be urgent. They're few, so a page asks for all of them to draw them in red. */
export const urgentTypes = ["vuln.kev", "vuln.named", "service.database_open", "device.ip_conflict", "dhcp.rogue_server", "signin.guessing", "eye.offline", "eye.unapproved", "eye.copied", "eye.elsewhere", "bus.suspended", "bus.unguarded", "worker.unguarded", "switch.unread"];

/** Whether somebody should see to it now. The home page and the results go by the same. */
export const isUrgent = ({ type, detail }: Event): boolean => urgentTypes.includes(type) && (detail?.kind !== "eyes" || type !== "eye.offline" || detail.wholeSite) && !(detail?.kind === "rogue_dhcp" && detail.allowed);

const hour = 3_600_000;

/** Events that say the same about several devices, at about the same time. They're one line. */
export interface Group {
  /** The newest one. */
  event: Event;
  others: Event[];
}

/** That Panoptes knows now what a device is. On the first day, that's most of what happens. */
export const isRecognized = ({ detail }: Event): boolean => detail?.kind === "classified" && detail.from === "" && detail.to !== "";

const joins = (event: Event) => isRecognized(event) || (isUrgent(event) && event.detail?.kind === "vulnerabilities" && !event.detail.worst.some((v) => v.passedOn));
const alike = (a: Event, b: Event) =>
  a.type === b.type && isRecognized(a) === isRecognized(b) && a.baseline === b.baseline && a.quietBecause === b.quietBecause && a.at.toDateString() === b.at.toDateString() && Math.abs(a.at.getTime() - b.at.getTime()) < hour;

/** Puts those that say the same together, in place of the newest of them. */
export function grouped(events: Event[]): Group[] {
  const groups: Group[] = [];
  for (const event of events) {
    const same = joins(event) ? groups.find(({ event: first }) => joins(first) && alike(first, event)) : undefined;
    if (same) same.others.push(event);
    else groups.push({ event, others: [] });
  }
  // Two devices aren't worth folding away.
  const few = ({ event, others }: Group) => isRecognized(event) && others.length === 1;
  if (!groups.some(few)) return groups;
  return groups.flatMap((g) => (few(g) ? [g.event, ...g.others].map((event): Group => ({ event, others: [] })) : [g])).toSorted((a, b) => b.event.at.getTime() - a.event.at.getTime());
}
