// How full the ranges are, address by address, and on which days a device was seen.

import type { Named } from "./types";
import type { NotWatched, OfflineEye, Unwatched } from "./watching";

export interface Occupancy {
  /** Those with the most addresses in use come first. */
  ranges: RangeOccupancy[];
  /** How many weren't listed. */
  more: number;
  /** Those that should be running, the longest first. */
  offline: OfflineEye[];
  /** All ranges that nobody is looking at, also those that weren't listed, by the reason. */
  unwatched: Unwatched[];
}

export interface RangeOccupancy {
  id: string;
  cidr: string;
  site: Named;
  space: Named;
  /** Addresses, each counted once. The new ones and the wrong ones are in use too. */
  inUse: number;
  isNew: number;
  wrong: number;
  gone: number;
  /** The range in equal parts, in order: addresses, or networks of a larger one. Empty for IPv6. */
  parts: Part[];
  /** How long the prefix of each part is: 32 for single addresses. */
  partPrefix: number;
  /** The wrong ones first, and then the new ones. There can be more. */
  marks: Mark[];
  /** Set if nobody is looking there. Then the rest is how things were. */
  notWatched?: NotWatched;
}

export interface Part {
  inUse: number;
  isNew: number;
  wrong: number;
  gone: number;
  openPorts: number;
}

export interface Mark {
  /** Its place in the parts. */
  part: number;
  ip: string;
  device: Named;
  wrong: boolean;
  isNew: boolean;
}

export interface DeviceDays {
  /** Written as 2026-09-24, in UTC. */
  from: string;
  /** One for each day, up to today. */
  days: DayState[];
}

/** Unknown is a day on which nobody can say, because no eye was watching, or nobody kept count. */
export type DayState = "seen" | "not_seen" | "unknown";

const number = (ip: string) => ip.split(".").reduce((all, n) => all * 256 + Number(n), 0);
const written = (n: number) => [24, 16, 8, 0].map((bits) => Math.floor(n / 2 ** bits) % 256).join(".");

/** What a part covers, as a query has it: an address, or a network. */
export function partOf({ cidr, partPrefix }: Pick<RangeOccupancy, "cidr" | "partPrefix">, at: number): string {
  const first = written(number(cidr.split("/")[0]!) + at * 2 ** (32 - partPrefix));
  return partPrefix === 32 ? first : `${first}/${partPrefix}`;
}

/** Where an address is in a range, or -1 if it isn't in it. */
export function placeOf({ cidr, partPrefix, parts }: Pick<RangeOccupancy, "cidr" | "partPrefix" | "parts">, ip: string): number {
  if (!/^\d+(\.\d+){3}$/.test(ip)) return -1;
  const at = Math.floor((number(ip) - number(cidr.split("/")[0]!)) / 2 ** (32 - partPrefix));
  return at >= 0 && at < parts.length ? at : -1;
}
