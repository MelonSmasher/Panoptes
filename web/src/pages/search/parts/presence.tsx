// Whether a device is there. Nobody can know that, but for the moment in which somebody sees it. So every page says
// when that was, and never that a device is "gone" because it wasn't seen for a while.

import { whenWords } from "../../../parts/dates";
import { called, list } from "../../../parts/words";
import type { Status } from "../data/types";
import type { NotWatched, Watcher } from "../data/watching";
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

/** What it's about: something on a network, the network itself, or several networks with the same reason. */
type About = "something" | "network" | "networks";

const whose: Record<About, string> = { something: "the", network: "its", networks: "their" };

/** What keeps eyes from looking, or a switch from saying. */
function cant({ why, address }: Watcher, names: string, about: About): string {
  const host = `the host of ${names}`;
  switch (why) {
    case "router":
      return address ? `${whose[about]} router ${address} doesn't answer ${names}` : `${whose[about]} ${about === "networks" ? "routers don't" : "router doesn't"} answer ${names}`;
    case "silent":
      return address ? `${address} doesn't answer ${names}` : `the addresses that have to answer first don't answer ${names}`;
    case "fewer":
      return `most devices there don't answer ${names} any more`;
    case "no_route":
      return `${host} has no usable route there`;
    case "interface":
      return `${host} isn't on ${about === "networks" ? "those networks" : "that network"}`;
    case "guard":
      return `the firewall guard on ${host} isn't in place`;
    case "not_allowed":
      return `the firewall guard on ${host} doesn't let it look there`;
    case "time":
      return `a look there takes ${names} too long`;
    case "turned_off":
      return about === "something" ? "the sweeps there are turned off" : `${whose[about]} sweeps are turned off`;
    default:
      return `${names} can't look there`;
  }
}

/** Why nobody is looking: "eye-lab is offline". */
export function whyNobody({ watchers }: NotWatched, about: About = "something"): string {
  const off = watchers.filter((w) => w.offline).map(({ who }) => called(who, "eye"));
  // Each has a host of its own, and for the rest one phrase is enough.
  const alike = Map.groupBy(watchers.filter((w) => !w.offline), ({ who, why, address }) => (["no_route", "interface", "guard", "not_allowed"].includes(why ?? "") ? who.id : `${why} ${address}`));
  return list([
    ...(off.length > 0 ? [`${list(off)} ${off.length > 1 ? "are" : "is"} offline`] : []),
    ...[...alike.values()].map((some) => cant(some[0]!, list(some.map(({ who }) => called(who, "eye"))), about)),
  ]);
}

/** Since when nobody is looking, and why. */
export const nobodyLooks = (missed: NotWatched, now = new Date()): string => `${missed.since ? `Nobody has looked since ${whenWords(missed.since, now).replace(/^(at|on) /, "")}` : "Nobody has ever looked there"}, because ${whyNobody(missed)}`;

/** For a device that a router remembers. It may be there or not, so it's neither here nor gone. */
export const notItself = (since: Date, now = new Date()): string => `Nobody has seen the device itself since ${whenWords(since, now).replace(/^(at|on) /, "")}`;
