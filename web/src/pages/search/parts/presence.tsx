// Whether a device is there. Nobody can know that, but for the moment in which somebody sees it. So every page says
// when that was, and never that a device is "gone" because it wasn't seen for a while.

import { whenWords } from "../../../parts/dates";
import { called, list } from "../../../parts/words";
import type { Status } from "../data/types";
import type { NotWatched } from "../data/watching";
import { Ago, forHowLong } from "./Ago";

interface Seen {
  status: Status;
  lastSeen: Date;
  notWatched?: NotWatched;
  /** Only a router still has its address. This is when anybody saw the device itself. */
  remembered?: Date;
}

/** Eyes go by every hour at the least, and it can take two rounds. After that, a device that still counts as here only does because nobody has looked. */
const lately = 2 * 3_600_000;

/** Somebody has seen it a short while ago. What a router still remembers is no reason to say so. */
export const isHere = ({ status, lastSeen, notWatched, remembered }: Seen, now = Date.now()): boolean => (status === "active" || status === "provisional") && !notWatched && !remembered && now - lastSeen.getTime() < lately;

/** What to say about a device that isn't here, or that nobody has looked for. Undefined for one that's here. */
export function absence(device: Seen, now = Date.now()): string | undefined {
  if (isHere(device, now)) return undefined;
  const { status, lastSeen } = device;
  // Eyes have looked, and it wasn't there.
  if (status === "stale") return `Not seen for ${forHowLong(lastSeen, now)}`;
  if (status === "retired") return `Hidden, not seen for ${forHowLong(lastSeen, now)}`;
  return `Last seen ${whenWords(device.remembered ?? lastSeen, new Date(now))}`;
}

/** The same with the exact time on hover. Nothing for a device that's here. */
export function Absence({ of: device }: { of: Seen }) {
  const words = absence(device);
  return words && <Ago date={(device.status === "active" && device.remembered) || device.lastSeen} words={words} />;
}

/** Why nobody is looking: "eye-lab is offline". */
export function whyNobody({ watchers }: NotWatched): string {
  const names = (offline: boolean) => watchers.filter((w) => w.offline === offline).map(({ who }) => called(who, "eye"));
  const [off, stuck] = [names(true), names(false)];
  return list([...(off.length > 0 ? [`${list(off)} ${off.length > 1 ? "are" : "is"} offline`] : []), ...(stuck.length > 0 ? [`${list(stuck)} can't look there`] : [])]);
}

/** Since when nobody is looking, and why. */
export const nobodyLooks = (missed: NotWatched, now = new Date()): string => `${missed.since ? `Nobody has looked since ${whenWords(missed.since, now).replace(/^(at|on) /, "")}` : "Nobody has ever looked there"}, because ${whyNobody(missed)}`;

/** For a device that a router remembers. It may be there or not, so it's neither here nor gone. */
export const notItself = (since: Date, now = new Date()): string => `Nobody has seen the device itself since ${whenWords(since, now).replace(/^(at|on) /, "")}`;
