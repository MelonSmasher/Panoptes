// What the pages know about switches, and about where devices are plugged in.

import type { PortErrors, PortPower, PowerUnit } from "../../../parts/portHealth";
import type { Named } from "./types";

/** A port of a switch, whose ID is the one that it has as a device. */
export interface PortRef {
  device: Named;
  port: string;
  /** The device isn't plugged in there, but somewhere behind a switch at the other end that nobody reads. */
  somewhereBehind?: boolean;
  /** Nobody announces itself there. It's only known by how many devices are on the port. */
  crowded?: boolean;
  /** Whatever was in between when the device got there isn't there any more, as far as anybody can tell. */
  nothingBetween?: boolean;
}

/** A switch port that a device was on, in one VLAN. */
export interface Location {
  at: PortRef;
  vlan?: number;
  /** The switch's name for the VLAN. Empty if it has none. */
  vlanName: string;
  mac: string;
  from: Date;
  /** Not set for where it is, or was when it was last seen. */
  to?: Date;
  lastSeen: Date;
  /** It was there the last time that the switch was read. */
  current: boolean;
  neighbors: Neighbor[];
  behind?: Behind;
  /** Several announce themselves on the port, an access point among them. So nobody knows what it's connected through. */
  several?: boolean;
  /** The port is one of an access point, which has the device in its own table. */
  onAccessPoint?: boolean;
  /** That port is a radio. If it's not set, that says nothing. */
  onRadio?: boolean;
  /** What somebody calls the Wi-Fi of its VLAN, if there's an access point on the port. */
  wifiNames?: string[];
  /** The same from other devices' sign-ins. */
  learnedWifiNames?: string[];
  /** The same from access points that have their devices in it. */
  taughtWifiNames?: string[];
  /** How the port runs, and what's written on it. Only for a device that's plugged in there itself, and the first two only if it still is. */
  bitsPerSecond?: number;
  duplex?: Duplex;
  written?: string;
  /** What power it gets there. Not set if it gets none, or if somebody else on the port can be the one who does. */
  power?: PortPower;
  /** What the access point there says its Wi-Fi is called. */
  accessPointWifiNames?: string[];
  /** It can have others that it hasn't said. */
  moreAccessPointWifiNames?: boolean;
}

export type Duplex = "half" | "full";

/** The Wi-Fi that a device has signed in to last, as a sign-in server says. */
export interface OwnWifi {
  name: string;
  /** All sign-ins since then were to this one. */
  since: Date;
  last: Date;
  /** It's on it now, as far as anybody can tell. */
  still: boolean;
  /** Where it's on it, with the switch's name for the VLAN. Not set if no switch says so for sure. */
  vlan?: number;
  vlanName: string;
  mac: string;
  /** Who asked the server: what it calls itself, its address, and the device that has that, if there's one. */
  askedBy: { name: string; address: string; device?: Named; accessPoint: boolean };
}

/** Another switch is on a port, or something else with many devices. */
export interface SwitchOnPort {
  /** It's a computer that forwards for others, as far as anybody knows. */
  computer?: boolean;
  /** The switch that it says it is. That one is read, and it may not be true. */
  leadsTo?: Named;
  /** That one couldn't be read since. Otherwise it was, and doesn't confirm it. */
  unasked?: boolean;
  port: PortRef;
  byCrowd: boolean;
  /** What was there before, if that was one device of a known type. */
  wasType?: string;
}

/** What a device is connected through: an access point, mostly, or another device that's read. */
export interface Behind {
  /** The ID is empty for an access point that isn't in the inventory. */
  device: Named;
  /** What kind of device that is. Not set if nobody knows. */
  type?: string;
  /** It's read, and has never told who's connected to it. */
  silent: boolean;
  accessPoint?: boolean;
  /** Nobody reads it. */
  notRead?: boolean;
  /** Other access points on the same port. The device can be connected to any of them. */
  others?: Named[];
}

/** Who's connected through an access point, by what the switches say, or the access point itself. */
export interface Connected {
  places: ConnectedPlace[];
  /** The server stops after a few hundred, and the counts have all of them. */
  now: ConnectedDevice[];
  nowCount: number;
  /** Who was there in the last seven days, and isn't now. */
  lately: ConnectedDevice[];
  latelyCount: number;
}

export interface ConnectedPlace {
  at: PortRef;
  /** When the switch was last asked. Not set if it never was. */
  read?: Date;
  /** It's a port of the access point itself. */
  own: boolean;
  others: Named[];
}

/** What a list says about a device beside its name. What nobody knows is empty. */
export interface Brief {
  type: string;
  maker: string;
  /** Something speaks for that maker, and it isn't sure. */
  makerProbable?: boolean;
  /** The account of whoever has it or mainly uses it. Only administrators get to see that. */
  person: string;
  personFullName?: string;
}

export interface ConnectedDevice {
  /** The ID is empty if it isn't in the inventory yet. */
  device: Named;
  about?: Brief;
  mac: string;
  vlan?: number;
  vlanName: string;
  at: PortRef;
  onRadio: boolean;
  /** As in Location. */
  wifiNames?: string[];
  /** The same from other devices' sign-ins. */
  learnedWifiNames?: string[];
  /** The same from access points that have their devices in it. */
  taughtWifiNames?: string[];
  since: Date;
  lastSeen: Date;
  /** Where it is now, for one that left. Not set if nobody has seen it since. */
  nowAt?: PortRef;
  nowBehind?: Behind;
}

/** A machine that announces itself on a port, in its own words. */
export interface Neighbor {
  protocol: string;
  name: string;
  description: string;
  capabilities: string[];
  /** The port at its end. */
  port: string;
  mac: string;
  ips: string[];
  /** Set if it's a switch that's read too. The port is empty if it's not known which one it is. */
  device?: PortRef;
  /** The device that it is, if that isn't one that's read: its MAC is on the port as well. */
  known?: Named;
  /** What it adds over LLDP-MED, as telephones, access points and docks do. */
  med?: Med;
}

/** Any of it can be empty. */
export interface Med {
  /** It says that people talk with it. Many say no more than that. */
  phone?: boolean;
  /** The device that's known has this as its own facts. If not, it can be a dock's word, and the device is the laptop on it. */
  itsOwn?: boolean;
  maker: string;
  model: string;
  hardware: string;
  /** What starts it, for many telephones. The software is what they run. */
  firmware: string;
  software: string;
  serial: string;
  /** What its owner calls it. */
  asset: string;
}

export interface SwitchSpanningTree {
  /** The known switch that is the root bridge. Not set if the root isn't a polled switch. */
  root?: Named;
  /** This switch is the root bridge itself. */
  isRoot: boolean;
  rootMac: string;
  rootPriority?: number;
  /** The port of this switch that leads toward the root. */
  rootPort: string;
  topologyChanged?: Date;
  /** Several spanning trees run on this switch (MSTP, PVST+, or multiple domains). */
  multipleTrees: boolean;
  /** Set when spanning tree was read earlier than the latest ports reading. */
  readAt?: Date;
}

export type PortStpState = "disabled" | "blocking" | "listening" | "learning" | "forwarding" | "broken" | "unknown";

export interface PortSpanningTree {
  state: PortStpState;
  since?: Date;
  rootPort: boolean;
}

export interface SwitchPorts {
  name: string;
  description: string;
  location: string;
  contact: string;
  /** When the ports and what's plugged in were read. Not set if they never were. */
  portsRead?: Date;
  hostsRead?: Date;
  /** When it started. Not set if it doesn't say. */
  started?: Date;
  /** Spanning tree summary for this switch. Not set if it doesn't report spanning tree. */
  spanningTree?: SwitchSpanningTree;
  /** In the order that the device has them in. */
  ports: SwitchPort[];
  vlans: SwitchVlan[];
  /** What it has to give over its cables. Not set, or empty, if it has none or doesn't say. */
  powerUnits?: PowerUnit[];
}

export interface SwitchVlan {
  id: number;
  name: string;
  /** The switch's own in it, with the length of their networks. */
  addresses: { address: string; /** Its interface isn't up. */ down: boolean }[];
}

/** What's in a port itself, by what it announces: an access point, a switch, or a telephone with a computer on it. */
export interface PluggedIn {
  /** The ID is empty if nobody knows more than the name that it announces. */
  device: Named;
  /** An eye reads it, so it has ports of its own to show. */
  read: boolean;
  /** How many others there are now. It's 0 for an uplink: everybody is behind that. */
  behind: number;
}

export interface SwitchPort {
  name: string;
  description: string;
  /** What an administrator wrote on it. */
  alias: string;
  /** A cable goes in here. The others are LAGs, VLAN interfaces and the like. */
  physical: boolean;
  /** The LAG that it's part of. Empty if it's none. */
  lag: string;
  /** Whether it's meant to work, and whether it does: up, down or something rarer. Empty if it isn't said. */
  admin: string;
  status: string;
  bitsPerSecond: number;
  /** Not set if the switch doesn't say. */
  duplex?: Duplex;
  /** The VLAN of untagged frames. */
  pvid?: number;
  tagged: number[];
  untagged: number[];
  /** Hosts are plugged in at an edge port. Behind an uplink, there's another switch. */
  role?: "edge" | "uplink";
  /** Why it has that role: override, neighbor, address or waiting. */
  roleReason: string;
  leadsTo?: Named;
  /** A switch that nobody reads is at the other end. Whoever gets there is somewhere behind it, and not plugged in here. */
  leadsOn?: boolean;
  /** As in PortRef. */
  crowded?: boolean;
  neighbors: Neighbor[];
  /** Not set if nobody can tell. Then what's attached can be plugged in there itself. */
  pluggedIn?: PluggedIn;
  /** What's plugged in there now comes first. The server stops after a few. */
  attached: Attached[];
  attachedCount: number;
  /** Spanning tree state of this port. Not set if not reported. */
  spanningTree?: PortSpanningTree;
  /** Neither is set if the switch isn't asked, or doesn't say. */
  errors?: PortErrors;
  power?: PortPower;
}

export interface Attached {
  /** The ID is empty if it isn't in the inventory yet. */
  device: Named;
  about?: Brief;
  mac: string;
  vlan?: number;
  current: boolean;
  lastSeen: Date;
  /** As in PortRef. */
  somewhereBehind?: boolean;
}

/** A device that's on another port or in another VLAN than before. */
export interface Move {
  /** Not set for a port that's new to it. */
  from?: PortRef;
  fromVlan?: number;
  to?: PortRef;
  toVlan?: number;
  /** It most likely went from one access point to another. If both are the same one, that was plugged in elsewhere. */
  roamed: boolean;
  /** The access points on the two ports back then. The ID is empty if it isn't in the inventory. */
  fromPoint?: Named;
  toPoint?: Named;
}

/** Which waiting addresses to ask for. All of them without either. */
export interface WaitingFilter {
  rangeId?: string;
  /** The router's ID as a device. It has to be one that's read. */
  deviceId?: string;
}

/**
 * Addresses behind routers where somebody answers, and only the router's ARP cache would say who.
 * They become devices once it has been read again.
 */
export interface Waiting {
  /** Can be more than are listed. */
  total: number;
  /** Only those that have any. */
  ranges: { id: string; count: number; routers: Named[] }[];
  routers: WaitingRouter[];
  /** Those that have waited longest come first. */
  addresses: WaitingAddress[];
}

export interface WaitingRouter {
  router: Named;
  /** Its ID in the settings. */
  switchId: string;
  count: number;
  /** When its ARP cache was last read in full. Not set if it never was. */
  lastRead?: Date;
}

export interface WaitingAddress {
  ip: string;
  space: Named;
  since: Date;
  lastAnswered?: Date;
  /** It becomes a device without a MAC address then, if nobody has said who it is. */
  until: Date;
  /** Can be empty for a moment. */
  routers: Named[];
}
