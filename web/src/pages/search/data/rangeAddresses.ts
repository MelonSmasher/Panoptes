import type { Named } from "./types";

/** What's known of every address of a range. */
export interface RangeAddresses {
  cidr: string;
  site: Named;
  space: Named;
  /** After so many days without a sign of it, a device only had its address. */
  windowDays: number;
  /** Each 256 addresses, in order. There's only one if there are no more than that. */
  blocks: AddressBlock[];
  /** Which of them the rest is about. */
  block: string;
  /** In order, without a gap. */
  stretches: Stretch[];
  /** What DHCP gives out, as somebody has said. No spans if there's no DHCP. Not set if nobody has said it. */
  dhcpPart?: { spans: Span[]; by: Named; at: Date };
  /**
   * What DHCP servers say themselves of the block. Only set if that's what counts, because nobody has said it, or too long ago. Without
   * servers, their lists are too old. others give out addresses there too, and haven't said everything about it lately.
   */
  dhcpListed?: { spans: Span[]; servers: string[]; others: string[] };
  /** What's said about that right now, also if nobody has said it, to send back with a change. */
  dhcpRevision?: string;
  /** From where to where DHCP was heard giving out addresses lately. There can be more. */
  dhcpHeard?: Span;
  /** Why no address in the block can look free, if that's so for all of them. */
  lacks?: Lack[];
  /** How many more days have to count, if nothing else happens. */
  daysLeft?: number;
  /** Somebody has said that all devices here can reach each other. */
  allReachable?: { by: Named; at: Date };
  /** True if "looks free" relied on allReachable rather than a router saying whom it reaches. */
  reliedOnReach?: boolean;
  /** True if an eye reaches this range through a router, so DHCP isn't overheard here. */
  routed?: boolean;
}

export type Lack =
  | "no_network"
  | "dhcp_unknown"
  | "dhcp_outdated"
  | "dhcp_other"
  | "router_unread"
  | "router_startless"
  | "router_other"
  | "router_untested"
  | "kept_apart"
  | "nobody_says_reach"
  | "not_looked_at"
  | "too_few_days";

export interface Span {
  first: string;
  last: string;
}

/** Addresses that somebody keeps for something. */
export interface Reservation extends Span {
  id: string;
  purpose: string;
  by: Named;
  at: Date;
}

/** What DNS calls an address. */
export interface DnsNames {
  names: string[];
  /** DNS didn't answer, so that there's no name says nothing. */
  unanswered: boolean;
  /** The server isn't set up with any DNS server. */
  nobodyToAsk: boolean;
}

export type AddressState = "in_use" | "had" | "reserved" | "dhcp" | "unsure" | "silent";

export type AddressBlock = { cidr: string } & Record<AddressState, number>;

/** Addresses in a row about which the same can be said. Days are in UTC, such as 2026-11-03. */
export interface Stretch {
  first: string;
  last: string;
  /** Had: a device had it, and nobody since. Unsure: nobody was seen there, and that says nothing. Silent: nobody has answered. The other two are what people have said. */
  state: AddressState;
  holder?: "device" | "eye" | "router" | "virtual_gateway" | "somebody";
  doubt?: "listed" | "entered" | "leased" | "asked_for" | "spoken_for" | "left_out" | "not_looked_at" | "gateway" | "dns_server";
  /** The device that has or had it, the eye, the router, or who still asks for it. The ID is only there for a device. */
  who: Named;
  mac?: string;
  lastSeen?: Date;
  /** Set if a device only counts as having it because a router still says so: when anybody else saw the device for the last time. */
  remembered?: Date;
  /** The last day of what speaks for somebody there, or on which an eye looked. */
  on?: string;
  /** Silent since this day. */
  since?: string;
  /** On how many days since then an eye went through them, and the most days in a row on which none did. */
  daysLooked: number;
  longestGap: number;
  /** Whatever the state is: somebody can have an address that's reserved for something else. */
  reservation?: Reservation;
  /** For silent addresses: thirty qualifying days passed with no sign of use. */
  looksFree?: boolean;
  /** The first of the days that count. */
  freeSince?: string;
  /** The first or last address of a network, so no host can have it. */
  noHost?: boolean;
}

/** The last number of an IPv4 address. */
export const hostOf = (ip: string): number => Number(ip.split(".")[3]);

/** Whether a range can be listed address by address. The server says the same. */
export const canList = (cidr: string): boolean => !cidr.includes(":") && Number(cidr.split("/")[1]) >= 16;
