// What the map needs from the server. Every name in here is text from the network.

export interface MapApi {
  sites(signal?: AbortSignal): Promise<MapSite[]>;
  map(siteId: string, signal?: AbortSignal): Promise<SiteMap>;
  /** Who would have no way to their gateway any more without something. It only calculates. */
  pull(pick: Pick, signal?: AbortSignal): Promise<Pulled>;
}

/** A switch or anything else on a map, one of its ports, or a cable. */
export type Pick = {
  /** Empty: all of it. A LAG's name is all of its cables. */
  port?: string;
  /** Only this VLAN is gone, and everything else stays: on that port, or without one, everywhere that it's connected to from there. */
  vlan?: number;
} & ({ siteId: string; /** Empty with a VLAN: the part of it with the most devices. */ node: string; /** What's on the other end of a cable. */ other?: { node: string; port: string } } | { /** In the inventory, for a page that has no map. */ deviceId: string });

export interface Named {
  id: string;
  name: string;
}

export interface MapSite extends Named {
  /** Switches, routers and access points that are read over SNMP. */
  polled: number;
  /** What's plugged into them now. */
  devices: number;
}

export interface SiteMap {
  site: Named;
  /** Those that are read come first, and among them those with the most links. */
  nodes: MapNode[];
  links: MapLink[];
  vlans: MapVlan[];
  /** How many didn't fit. */
  moreNodes: number;
  moreLinks: number;
  moreVlans: number;
}

export interface MapNode {
  /** Only good within one map. */
  id: string;
  name: string;
  kind: "switch" | "router" | "access_point" | "eye" | "unknown";
  /** It's read over SNMP. Otherwise there can be more behind it than the map shows. */
  polled: boolean;
  device?: Named;
  /** Set if it's at another site, and only here because of a link. */
  otherSite?: Named;
  lastSeen?: Date;
  /** It hasn't answered for a while, so this is how things were. */
  stale: boolean;
  description: string;
  /** What the inventory knows of it, such as "NX-24" and "Northgate OS 7.4". */
  model?: string;
  system?: string;
  addresses: string[];
  mac: string;
  /** How many devices are plugged into it. */
  devices: number;
  /** Finds them. Empty if it isn't read. */
  query: string;
  /** Those with devices on them. */
  ports: MapPort[];
  morePorts: number;
  /** Those that its devices are in, whether or not the ports have them. */
  vlans: MapVlan[];
  moreVlans: number;
}

export interface MapPort {
  name: string;
  alias: string;
  devices: number;
  query: string;
  vlans: MapVlan[];
  moreVlans: number;
  /** Who announces themselves there and isn't on the map, such as a phone. */
  neighbors: string[];
}

export interface MapVlan {
  /** Not set if the switch doesn't say. */
  id?: number;
  name: string;
  devices: number;
  query: string;
}

export type LinkStpState = "forwarding" | "blocked" | "unknown";

export interface MapLink {
  a: LinkEnd;
  b: LinkEnd;
  /** Whether both ends say so. If not, the other one isn't read, or doesn't hear the first. */
  bothEnds: boolean;
  /** lldp, cdp, or forwarding if it was only worked out from where addresses are. */
  sources: string[];
  /** More than one if it's a LAG. */
  cables: number;
  lastSeen?: Date;
  /** It was there the last time that anyone looked. */
  current: boolean;
  /** Spanning tree state, if either end reports it. */
  stpState?: LinkStpState;
  /** Node ID of the switch blocking this link, when stpState is "blocked". */
  blockedBy?: string;
  /** When that switch said so, if spanning tree was left out of its latest reading. */
  stpReadAt?: Date;
}

export interface LinkEnd {
  node: string;
  /** Empty if it isn't known. */
  port: string;
  /** The ports that make it up, if it's a LAG. */
  members: string[];
  /** Of one cable. 0 if it isn't known. */
  bitsPerSecond: number;
}

export interface Pulled {
  /** The devices that would have no way left. */
  devices: number;
  /** There can be more. */
  atLeast: boolean;
  critical: number;
  groups: PulledGroup[];
  /** Those that this was measured against. */
  gateways: PulledGateway[];
  /** What else is cut off, and what was picked. */
  behind: PulledMachine[];
  anotherWay: number;
  /** The same over a link that's only worked out from where addresses are seen. */
  maybeAnotherWay: number;
  ways: PulledWay[];
  /** Of those with another way or another gateway: it isn't known whether their VLAN is on all of the way. */
  vlansUnknown: number;
  /** Of the devices: they haven't said anything lately, and count where they were last heard. */
  quiet: number;
  /** Not of the devices: they were on it before, and only a router still has their address. */
  onlyRouterKnows: number;
  /** Switches that aren't cut off and have a part in this, though they don't say who's on them, or don't answer. */
  goesBy: PulledMachine[];
  missingVlans: { name: string; port: string; vlan: number }[];
  /** They lose one gateway, and another one is left. */
  anotherGateway: number;
  /** On a LAG that two switches share. */
  alsoOnAnotherSwitch: number;
  /** They keep another connection, on another port or in another network. */
  alsoElsewhere: number;
  /** Of the devices: something that says that it routes is still there for them. */
  stillHasRouter: number;
  unknown: { reason: "no_network" | "no_gateway" | "gateway_not_placed" | "no_way" | "behind_which" | "no_place" | "which_vlan" | "other_switch" | "not_ours" | "between" | "another_router" | "other"; network: string; devices: number; /** The switch that nobody reads and that may have another way, for "between". */ notRead?: string }[];
  eyes: { name: string; /** Nobody knows whether it's cut off. */ unknown: boolean; /** Those that no other eye hears. */ networks: string[]; switches: string[]; /** As for a machine. */ notRead?: string; /** It stays connected but loses coverage of these networks or this VLAN. */ onlyHears?: boolean; /** No other eye hears that. */ onlyOne?: boolean }[];
  lag?: { cables: number; up: number; left: number };
  /** How many switches it's made of, if there are several. */
  stack: number;
  /** Nothing goes through it now. */
  down: boolean;
  /** Nobody knows a gateway there, so it goes by the side that has most. The gateway could be on the other one. */
  sideUnknown?: boolean;
  /** Sites that keep a gateway each, and lose each other. */
  apart: Named[];
  /** How many sites were looked at, if cables lead to more than that. */
  sitesRead?: number;
  /** Spanning tree blocks it, so nothing goes through it now. */
  stpBlocked?: boolean;
  /** When that was read, if spanning tree was left out of the latest reading. */
  stpReadAt?: Date;
  /** Set if it's about a VLAN. The devices are then those that keep no other network. */
  off?: VlanOff;
}

/** What else there is to say if only a VLAN is gone. */
export interface VlanOff {
  vlan: number;
  /** How many keep another network. */
  lose: number;
  /** What else these have isn't known. */
  loseRestUnknown: number;
  mayLose: number;
  /** Set if it's none at all: that's certain, or nobody is seen there, or nobody can say. */
  nobody?: "proven" | "seen" | "unknown";
  /** Those that stand by themselves, the most important first. They aren't in the groups. */
  servers: VlanServer[];
  /** Others may use one of them, and nobody can say who. */
  othersUnknown: boolean;
  /** Servers that send their lists, and fit no device. */
  serversWithoutPlace: string[];
  /** Two or more: they lose this link. */
  routers: { machine: PulledMachine; /** Its default route goes through the VLAN. */ defaultRoute: boolean }[];
  /** Those whose management address is in it. */
  managed: Machines;
  /** Names of Wi-Fi that lead into it, and on which access points. */
  wifi: { name: string; on: Machines }[];
  scopes: { network: string; givenOut: number }[];
  /** Ports that have it, with a machine on them that nobody has seen in it. */
  quietPorts: { ports: number; list: { switch: Named; port: string; device: Named; type: string }[] };
  /** Where this part of it is, and the other parts with the same number. */
  sites: Named[];
  otherParts: { /** One of its switches, to ask there. */ switch: Named; sites: Named[]; devices: number }[];
  /** Switches that it may go on to. Those say nothing about it. */
  mayGoOnTo: string[];
  /** It's the port's untagged one. */
  untagged: boolean;
  /** Nobody knows its gateway, and it would be in two parts. */
  twoParts: boolean;
}

export interface Machines {
  switches: number;
  accessPoints: number;
  /** Critical ones first. There can be more. */
  list: PulledMachine[];
}

export interface VlanServer {
  device: PulledDevice;
  /** The switch that it's on. */
  on: Named;
  needs: Need[];
}

/** Who needs a server from other networks, and how that's known. */
export interface Need {
  from: "scopes" | "heard" | "sign_ins" | "dns";
  /** The server's name and its device don't confirm each other. */
  probably: boolean;
  /** Networks, or for sign-ins, devices. */
  number: number;
  /** Each with how many addresses it gave out there, or how many signed in. */
  networks: { cidr: string; number: number }[];
  /** For the addresses that it gives out: who else does. */
  shared?: "only_one" | "one_of_two" | "both_lost" | "partner_unknown";
}

/** What a device or a machine has in a VLAN that's off, and what it keeps. */
export interface InVlan {
  fate: "cut_off" | "loses" | "rest_unknown" | "may";
  keeps: number[];
  tagged: boolean;
  address: string;
  services: ("dhcp" | "dns" | "directory" | "sign_in" | "files" | "database" | "web")[];
}

export interface PulledDevice {
  device: Named;
  critical: boolean;
  known: boolean;
  /** Empty if it's only known to be there or behind it. */
  port: string;
  /** As in the inventory. Empty if that isn't known. */
  type: string;
  vlans: number[];
  /** Set if it's about a VLAN. */
  inVlan?: InVlan;
}

export interface PulledGroup {
  node: string;
  name: string;
  /** What they're behind, if that doesn't say itself who's on it. */
  through: string;
  devices: number;
  /** Critical ones first, then known ones. */
  list: PulledDevice[];
  /** What all of them are, the most first. */
  kinds: { type: string; devices: number }[];
  vlans: number[];
  /** The node that through is, and the switch in the inventory that the ports are on. */
  throughNode: string;
  portsOf: string;
  /** That switch in the inventory, or empty. */
  device: string;
  /** They aren't among the devices: whether they're cut off can't be said. */
  may: boolean;
  more: number;
  /** Also finds those that have left. Empty if it would find others too. */
  query: string;
  ports: string[];
  /** If it's about a VLAN: how many of them keep another one, and in which of the two parts they'd be. */
  lose?: number;
  part?: number;
}

export interface PulledGateway {
  name: string;
  address: string;
  /** Where it is, or whose port it's on. Empty if nobody knows. */
  node: string;
  port: string;
  networks: string[];
  lostBy: number;
  /** Those of its networks that have no other one. */
  onlyFor: string[];
  /** Several routers share the address. */
  virtual: boolean;
  /** Nobody names it as a gateway. */
  onlySaysSo: boolean;
  /** Devices were measured against it. */
  measured: boolean;
  /** The networks where nobody names a gateway, and it's only taken for it because it says that it routes. */
  guessedFor: string[];
  pulled: boolean;
  /** Itself in the inventory, if it's about a VLAN. */
  device?: string;
}

export interface PulledMachine {
  node: string;
  name: string;
  kind: MapNode["kind"];
  /** It says who's on its ports. */
  read: boolean;
  stale: boolean;
  lastSeen?: Date;
  devices: number;
  picked: boolean;
  /** It isn't among the devices, so it's said apart. */
  critical: boolean;
  /** No active way to a gateway is known even now, so Panoptes can't say whether it would be cut off. */
  wayUnknown?: boolean;
  /** The switch that it stays connected to and that nobody reads, if it's because of that. It may have another way. */
  notRead?: string;
  /** Itself in the inventory, or empty. */
  device: string;
  /** Where it's plugged in, and the VLANs there, if nobody reads it. */
  port: string;
  on: string;
  onDevice: string;
  vlans: number[];
  /** The one that it's read at. For a router, the one in the VLAN that this is about. */
  address?: string;
}

export interface PulledWay {
  name: string;
  port: string;
  to: string;
  workedOut: boolean;
  /** Spanning tree blocks this backup link now, holding it in reserve. */
  stpBlocked?: boolean;
  /** Spanning tree state on this link isn't known. */
  stpUnknown?: boolean;
}
