import type { Named, Status } from "./types";

/** What only people can tell: that two devices are one, or that one is two. */
export interface SameDeviceApi {
  /** Which devices are probably the same as some of these, and why. Up to 100. */
  likelySame(ids: string[], signal?: AbortSignal): Promise<LikelySame[]>;
  /** What people have decided about a device, the newest first, and what can be split off from it. */
  decisions(id: string, signal?: AbortSignal): Promise<Decisions>;
  /** What would come of merge(). Fails with FailedPrecondition if they can't be one. The message says why. */
  previewMerge(id: string, other: string, signal?: AbortSignal): Promise<Merged>;
  /** Makes one device of two. The first one stays, unless only the other way round is possible. */
  merge(id: string, other: string): Promise<Decided>;
  /** Remembers that two devices really are two. */
  keepApart(id: string, other: string): Promise<string>;
  /** What the new device would be. */
  previewSplit(id: string, off: Part[], signal?: AbortSignal): Promise<{ off: Outline; shared: SharedTime[] }>;
  /** Makes a device of its own out of a part of one. */
  split(id: string, off: Part[]): Promise<Decided & { shared: SharedTime[] }>;
  /** Takes a decision back. If that has merged two again, it is a decision of its own. */
  undo(decision: string): Promise<{ decision?: string; shared: SharedTime[] }>;
}

/** An address that both used while they were one, and when that was. Nobody can say which of them it was at what time. */
export interface SharedTime {
  ip: string;
  space: Named;
  from: Date;
  to: Date;
}

/** Why two are probably one: at least one of name, sharedIps, eye and listed. */
export interface LikelySame {
  /** The one that was asked for. */
  id: string;
  other: Named;
  otherIp?: string;
  otherMac?: string;
  otherVendor?: string;
  /** What both call themselves. */
  name?: string;
  /** The addresses that both answer for, which are two at least. */
  sharedIps: string[];
  /** The eye that says that both are network cards of its own computer. */
  eye?: Named;
  /** One of them is a switch or a router that Panoptes reads, and lists the other one as an interface of its own. */
  listed?: ListedInterface;
  /** They've been here at the same time. */
  atOnce: boolean;
}

/** What a switch or a router says of an interface, and where an eye has seen that. Only the switch says that it's its own. */
export interface ListedInterface {
  /** The other one lists it. If not, the one that was asked for does. */
  byOther: boolean;
  /** What it calls the interface. */
  name?: string;
  mac: string;
  ip: string;
}

export interface Decided {
  decision: string;
  /** The device that stayed, or the new one. */
  id: string;
}

/** Something that can become a device of its own: a MAC address, or an address that nobody knows one for. */
export interface Part {
  mac?: string;
  /** Where the MAC address is the device's, if that's not everywhere. Or whose address it is. */
  space?: string;
  ip?: string;
}

export interface Decision {
  id: string;
  at: Date;
  by: string;
  what: "merged" | "split_off" | "split_from" | "kept_apart";
  other: Named;
  /** The addresses that it was about. */
  macs: string[];
  ips: string[];
  /** Nothing newer is in the way. */
  canUndo: boolean;
  /** Nobody has decided it: Panoptes found it out. */
  itself?: boolean;
}

export interface Decisions {
  decisions: Decision[];
  device: Outline;
}

export interface Merged {
  /** What there would be. */
  merged: Outline;
  /** Only the other one can stay. */
  swapped: boolean;
}

/** A device in short. */
export interface Outline {
  id: string;
  name: string;
  status: Status;
  names: string[];
  macs: { mac: string; vendor?: string; space?: Named }[];
  ips: { ip: string; space: Named; mac?: string }[];
  tags: string[];
}
