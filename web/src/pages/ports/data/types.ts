// What the page of all ports needs from the server. Names, and what's written on a port, are text from the network.

import type { PortErrors } from "../../../parts/portHealth";
import type { PluggedIn, PortRef } from "../../search/data/network";
import type { Named } from "../../search/data/types";

export interface PortsApi {
  /** Without a size, it's as many as the server likes. */
  ports(filter: PortFilter, page: { cursor?: string; size?: number }, signal?: AbortSignal): Promise<PortPage>;
  /** Who is on a port and who was, the newest first. */
  hosts(at: PortAt, cursor?: string, signal?: AbortSignal): Promise<{ hosts: PortHost[]; next?: string }>;
  /** When it went up and down, the newest first. */
  changes(at: PortAt, cursor?: string, signal?: AbortSignal): Promise<{ changes: PortChange[]; next?: string; leftOut: number }>;
  /** The VLANs of all switches, or of those at a site, by number. */
  vlans(siteId: string, signal?: AbortSignal): Promise<Vlan[]>;
  /** Where the same list is as a file. */
  fileUrl(filter: PortFilter): string;
}

/** The switch goes by its ID as a device. */
export interface PortAt {
  switchId: string;
  port: string;
}

/** A port has to fit all that's set. */
export interface PortFilter {
  siteId?: string;
  switchId?: string;
  /** A part of its name, or of what's written on it. */
  text?: string;
  state?: PortState;
  /** Down for at least so many days, and not switched off. Those that have been down the longest come first. */
  freeDays?: number;
  vlan?: number;
  /** A part of the name or MAC address of who announces itself there. */
  neighbor?: string;
  /** The two ends of its cable don't agree on any of these. Each cable is there once, by one of its ends. */
  mismatches?: Mismatch[];
  /** Frames went wrong on it since yesterday. Those with the most come first. */
  withErrors?: boolean;
}

export type PortState = "up" | "down" | "switched_off";
export type Mismatch = "vlan" | "speed" | "duplex";

export interface PortPage {
  ports: ListedPort[];
  /** Asks for more. Not set if that's all. */
  next?: string;
  total: number;
  /** How many there would be in each state if the filter didn't ask for one. */
  states: Record<PortState, number>;
  /** How many others are down, and haven't been watched for as long as the filter asks, or not until now. */
  unsure: number;
  /** A file has no more ports than this. */
  fileLimit: number;
}

/** How a port runs, or the one at the other end of its cable. */
export interface Runs {
  /** 0 if it doesn't say. */
  bitsPerSecond: number;
  duplex: "full" | "half" | "";
  untagged: number[];
  tagged: number[];
}

export interface ListedPort extends Runs {
  /** The ID is empty if the switch isn't in the inventory yet. */
  switch: Named;
  site: Named;
  name: string;
  /** What an administrator wrote on it. */
  alias: string;
  description: string;
  /** The LAG that it's part of. Empty if it's none. */
  lag: string;
  /** Not set if the switch doesn't say. */
  state?: PortState;
  since?: Since;
  /** There's another switch behind it. */
  uplink: boolean;
  leadsTo?: Named;
  neighbors: PortNeighbor[];
  /** As on the switch's own page. */
  pluggedIn?: PluggedIn;
  /** Finds what's on it now. Empty if nothing can say that. */
  query: string;
  /** Only if it's a port of a switch that's read, and the only one on the cable. */
  otherEnd?: OtherEnd;
  mismatches: Mismatch[];
  lastHost?: PortHost;
  /** Since when it's been read without a long break. What's said about the time before that is the switch's word. */
  watchedSince?: Date;
  /** The switch hasn't told for more than a day how its ports are, so all of this is from then. */
  asOf?: Date;
  /** How many are on it now. For the member of a LAG, it's about the LAG, as the last one is. */
  devices: number;
  /** Not set if its switch isn't asked, or doesn't say. */
  errors?: PortErrors;
}

export interface OtherEnd extends Runs {
  asOf?: Date;
  at: PortRef;
}

/** When something came into its state: after one moment, and by another. */
export interface Since {
  /** Not set if it's been like that at least since the other one, and nobody knows for how much longer. */
  after?: Date;
  by: Date;
}

export interface PortNeighbor {
  name: string;
  mac: string;
  /** Its own port on that cable. */
  port: string;
  /** The device that it is, if that's known. */
  device?: Named;
}

export interface PortHost {
  /** The ID is empty if it isn't in the inventory any more. */
  device: Named;
  mac: string;
  vlan?: number;
  from: Date;
  /** When it turned up somewhere else. */
  to?: Date;
  lastSeen: Date;
  /** It was there the last time that anyone looked. */
  current: boolean;
}

/** All that goes by one number. Two sites can use the same one for different networks. */
export interface Vlan {
  id: number;
  /** What the switches call it, the most common name first. Empty if none of them has a name for it. */
  names: string[];
  /** The server stops after a few. */
  moreNames: number;
  /** Where switches have an address of their own in it, in the order of the names. */
  networks: VlanNetwork[];
  moreNetworks: number;
  wifiNames: string[];
  moreWifiNames: number;
  untaggedPorts: number;
  /** Without those that have it untagged as well. */
  taggedPorts: number;
  /** Those that know it, or have it on a port. */
  switches: number;
  /** Those that are in it now. */
  devices: number;
  /** Finds them, and those that were in it when they were last seen. Empty if there's nobody. */
  query: string;
}

export interface VlanNetwork {
  cidr: string;
  /** What the switch with an address there calls the VLAN. Empty if it has no name for it. */
  name: string;
}

export interface PortChange {
  what: "up" | "down" | "switched_on" | "switched_off";
  since: Since;
}
