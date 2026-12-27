import type { TimelineEntry } from "../data/types";
import type { Roaming } from "./roaming";

type Turn = Extract<TimelineEntry, { kind: "service_started" | "service_ended" | "address_gained" | "address_lost" }>;

/** Two events that take turns, such as a port that opens and closes all day. */
export interface Turns {
  kind: "turns";
  /** When the last one was, and the first one. */
  at: Date;
  since: Date;
  /** The latest first. */
  entries: Turn[];
  /** There can be more of them before that, which haven't been loaded. */
  more: boolean;
}

/** How many of them it takes. Twice there and back is where it starts to look like a habit. */
const enough = 4;

/** What an event is about, which both of the two have in common. Not set for events that have no opposite. */
function subject(entry: TimelineEntry | Roaming): string | undefined {
  switch (entry.kind) {
    case "service_started":
    case "service_ended":
      return JSON.stringify([entry.protocol, entry.port, entry.transport]);
    case "address_gained":
    case "address_lost":
      return JSON.stringify([entry.ip, entry.space.id]);
  }
}

/** Makes one entry of those that take turns without anything else in between. Entries come latest first, and more says that there are earlier ones to load. */
export function takeTurns(entries: (TimelineEntry | Roaming)[], more: boolean): (TimelineEntry | Roaming | Turns)[] {
  const all: (TimelineEntry | Roaming | Turns)[] = [];
  for (let i = 0; i < entries.length; ) {
    const first = entries[i]!;
    const about = subject(first);
    let end = i + 1;
    while (about !== undefined && end < entries.length && subject(entries[end]!) === about && entries[end]!.kind !== entries[end - 1]!.kind) end++;
    if (end - i < enough) {
      all.push(first);
      i++;
      continue;
    }
    all.push({ kind: "turns", at: first.at, since: entries[end - 1]!.at, entries: entries.slice(i, end) as Turn[], more: more && end === entries.length });
    i = end;
  }
  return all;
}
