import type { DnsNames, RangeAddresses, Reservation, Span } from "./rangeAddresses";
import type { Named } from "./types";

/** Who has an address, and who had it before. */
export interface AddressApi {
  /** Everybody who had it, the newest first, or only who had it at some time. The cursor comes from the page before. */
  holders(ip: string, which?: { at?: Date; cursor?: string }, signal?: AbortSignal): Promise<Holders>;
  /** What's known of every address of a range. A larger one comes 256 addresses at a time, such as 192.0.2.0/24. Fails with InvalidArgument for one that's too large. */
  rangeAddresses(id: string, block?: string, signal?: AbortSignal): Promise<RangeAddresses>;
  /** Where to download all of them. */
  rangeFile(id: string): string;
  /** Keeps up to 256 of them for something. Fails with FailedPrecondition if one is in use, and with AlreadyExists if one is reserved. */
  reserve(rangeId: string, which: Span, purpose: string): Promise<Reservation>;
  cancelReservation(id: string): Promise<void>;
  /** Says what DHCP gives out. No spans if there's no DHCP, and undefined if nobody knows. */
  setDhcpPart(rangeId: string, spans?: Span[], revision?: string): Promise<void>;
  /** Says whether all devices in the network of a range can reach each other. */
  setAllReachable(rangeId: string, reachable: boolean): Promise<void>;
  /** Says that whoever had an address before doesn't need it any more. */
  letGo(rangeId: string, ip: string): Promise<void>;
  /** Has the server ask its own DNS server what one address is called. */
  dnsNames(rangeId: string, ip: string, signal?: AbortSignal): Promise<DnsNames>;
}

export interface Holders {
  holders: Holder[];
  /** Set if there are older ones. */
  next?: string;
  /** Only if there was a time: who else it could have been. Whoever used it too around then has the reason "contested". */
  others?: Holder[];
  /** Only if there was a time: where no eye was looking at the address then. */
  unwatched?: Unwatched[];
  /** It was so long ago that nobody knows any more whether an eye was looking. */
  forgotten?: boolean;
  /** Only without a time: who else uses the address right now. They have no end, and "from" is when they were first seen with it lately. */
  alsoUsing?: Holder[];
}

export interface Unwatched {
  space: Named;
  /** Not set if nobody knows since when, or if it's still so. */
  from?: Date;
  to?: Date;
  /** The ones that should have looked. Empty if none was meant to. */
  eyes: Named[];
}

export interface Holder {
  /** As it's called now. */
  device: Named;
  /** Nobody has seen it for so long that it isn't in the inventory any more. */
  retired: boolean;
  space: Named;
  mac?: string;
  from: Date;
  /** When the device was last seen with it. */
  lastSeen: Date;
  /** When it was clear that it was over. Not set if it still has it. */
  to?: Date;
  /** Why it was over. Not set if it isn't, or if a newer server has a reason that this app doesn't know. */
  ended?: Ended;
  contested: boolean;
  /** It surely had it at the time that was asked for: it was seen there around then, an eye was looking, and nobody else used it. */
  certain: boolean;
  /** When it was seen with it for the last time until then, and for the first time from then on, as far as that's still known. */
  seenBefore?: Date;
  seenAfter?: Date;
  /** Set if it only counts as having it because a router still says so: when anybody else noticed the device last. */
  remembered?: Date;
}

export const endings = {
  taken: "then another device had it",
  claimed: "then another device had it",
  absent: "then nobody answered there any more",
  unwatched: "then nobody looked there any more",
  contest_over: "several had used it, and then it was another one's",
  retired: "then it was forgotten, because nobody had seen it for a while",
  late: "that only turned out later",
  contested: "another device had it",
} as const;

export type Ended = keyof typeof endings;
