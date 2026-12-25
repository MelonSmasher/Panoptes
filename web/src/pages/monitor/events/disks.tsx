import { Pivots } from "../../../parts/Pivots";
import { counted } from "../../../parts/words";
import type { Event } from "../data/types";
import type { Said } from "./said";

type Disk = Extract<NonNullable<Event["detail"]>, { kind: "disk" }>;

const parts: Record<string, string> = {
  database: "the database",
  history: "the history in the database",
  messages: "messages on their way",
  search: "the search index",
  pictures: "screenshots",
};

const part = (name: string): string => parts[name] ?? name;

/** "the database, and the search index", as the alerts say it. */
const all = (holds: string[]): string => holds.map((name, i) => (i > 0 && i === holds.length - 1 ? `and ${part(name)}` : part(name))).join(", ");

/** Says that a disk is filling up, or that it isn't any more. */
export function disk(type: string, { holds, percent, urgent, daysLeft, fastest, loudEyes }: Disk): Said {
  const who = `The disk with ${all(holds)}`;
  if (type === "disk.freed") return { who, what: `Has room again: it's ${percent}% full` };
  return {
    who,
    what: (
      <>
        Is {urgent ? "nearly full" : "filling up"}: it's at {percent}%
        {daysLeft !== undefined && `, and at this pace, there's no room left in ${counted(daysLeft, "day")}`}
        {fastest && `. What grows fastest is ${part(fastest)}`}
        {loudEyes.length > 0 && (
          <>
            . Far more than usual came from <Pivots filter="eye" of={loudEyes} />
          </>
        )}
      </>
    ),
  };
}
