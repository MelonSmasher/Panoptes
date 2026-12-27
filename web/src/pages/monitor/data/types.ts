// What the Monitor pages need from the server. The pages only know the MonitorApi interface:
// server.ts asks the server, and sample/ makes something up.

import type { PowerUnit } from "../../../parts/portHealth";
import type { PageChange } from "../../search/parts/PageChange";
import type { SiteChange } from "../../search/parts/SiteChange";
import type { Move, PortRef, SwitchOnPort } from "../../search/data/network";
import type { Named } from "../../search/data/types";
import type { Contest, VirtualGateway } from "../../search/parts/contest";
import type { WhoseChange } from "../../search/parts/WhoseNow";

export type { Named };

export interface MonitorApi {
  /** What happened, the newest first. The cursor comes from the page before. */
  events(filter: EventFilter, cursor?: string, signal?: AbortSignal): Promise<EventPage>;
  /** How many of them there were in each of these steps. It doesn't go by the filter's own times. */
  countEvents(filter: EventFilter, steps: Steps, signal?: AbortSignal): Promise<number[]>;

  // The rest takes an administrator.

  /** Where alerts can go, and who's told about what. */
  notifications(signal?: AbortSignal): Promise<Notifications>;
  createChannel(channel: ChannelSettings, secret: string): Promise<Channel>;
  /** Without a secret, it keeps the one it has. */
  updateChannel(id: string, channel: ChannelSettings, secret?: string, revision?: string): Promise<Channel>;
  /** Its subscriptions go too, and so does what it hasn't delivered yet. */
  deleteChannel(id: string): Promise<void>;
  /** Sends a test message, and waits a while for what comes of it. */
  testChannel(id: string): Promise<Delivery[]>;

  /** Replaces everyone who was told about a trigger before. */
  subscribe(trigger: string, to: Subscription[], revision?: string): Promise<void>;

  /** The searches that alert somebody about what they find, by name. */
  rules(signal?: AbortSignal): Promise<Rule[]>;
  /** Starts with what matches now, none of which causes an alert. */
  createRule(rule: RuleSettings): Promise<Rule>;
  updateRule(id: string, rule: RuleSettings, revision?: string): Promise<Rule>;
  /** Its subscriptions go too. */
  deleteRule(id: string): Promise<void>;
  /** What a rule would match right now. */
  previewRule(searchId: string, ignored: Ignored[], signal?: AbortSignal): Promise<Preview>;

  /** What was sent, or should have been, the newest first. The cursor comes from the page before. */
  deliveries(filter: DeliveryFilter, cursor?: string, signal?: AbortSignal): Promise<DeliveryPage>;
  /** Tries again to deliver one that was given up on. */
  retry(delivery: Delivery): Promise<void>;
}

export interface EventFilter {
  /** Only this type, such as device.new. */
  type?: string;
  /** Only these types. */
  types?: string[];
  /** Only at this site. */
  siteId?: string;
  /** Only about this device, and those that were merged into it. */
  deviceId?: string;
  /** Only from this time on, and only from before that time. */
  from?: Date;
  until?: Date;
  /** Leaves out what was found when a network was looked at for the first time. */
  hideBaseline: boolean;
  /** How many on each page, up to 200. */
  atOnce?: number;
}

/** Equal parts of a time, one after the other. */
export interface Steps {
  from: Date;
  /** How long each of them is, in seconds. */
  seconds: number;
  /** How many there are, up to 100. */
  count: number;
}

export interface EventPage {
  events: Event[];
  /** Asks for older events. Not set on the last page. */
  next?: string;
  /** Every type that there is, in the order to show them. */
  types: string[];
}

export interface Event {
  id: string;
  /** Such as device.new. It may be one that this app doesn't know. */
  type: string;
  at: Date;
  /** It isn't news, so nobody was told. */
  baseline: boolean;
  /** Why it isn't. Not set if the server didn't say, or has a reason that this app doesn't know. */
  quietBecause?: QuietReason;
  /** The device it's about, under the name that it has now. */
  device?: Named;
  site?: Named;
  /** Not set if the type says it all. */
  detail?: EventDetail;
}

/** The first look at a network, the first scan of a device, new data about vulnerabilities, and new rules for comparing versions. */
export type QuietReason = "first_look" | "first_scan" | "new_data" | "new_rules" | "visitor" | "update" | "only_signed_in" | "other_site" | "only_possible";

export type EventDetail =
  /** The old one is empty if it had none in this address space before. */
  | { kind: "ip_changed"; from: string; to: string; space: Named }
  | ({ kind: "ip_conflict"; ip: string; space: Named } & Contest)
  /** A virtual gateway that nobody had seen before. Who said so is a MAC address, and empty if it was the gateway's own. The interface is empty if the eye didn't overhear it. */
  | { kind: "gateway"; ip: string; space: Named; gateway: VirtualGateway; eye: Named; interface: string; saidBy: string; pluggedIn?: PortRef }
  /** An eye that's gone for good from somewhere, with nobody in its place. */
  | { kind: "last_watch"; eye: Named; reason: "revoked" | "silent" | "unassigned" | "other"; left: Date; devices: number }
  /** Two eyes that contradict each other. The first device has the address. Without an address, it's about names. */
  | { kind: "disagreement"; eyes: Named[]; addresses: number; names: number; ip: string; devices: Named[]; since: Date }
  /** A switch says that another device's MAC address is its own. */
  | { kind: "claimed_host"; interface: string; mac: string; device: Named; pluggedIn?: PortRef }
  /** The new one is empty if the device has no name any more. */
  | { kind: "hostname_changed"; from: string; to: string }
  /**
   * What kind of device it counts as, because of what it shows of itself or because somebody said
   * so. The old one is empty if nobody had known, and the new one if nobody knows any more.
   */
  | { kind: "classified"; from: string; to: string }
  /** Going by who signs in to the network. */
  | ({ kind: "whose" } & WhoseChange)
  /** The network is empty if it's not known. */
  /** Allowed: somebody has said since that it belongs there. */
  | { kind: "rogue_dhcp"; server: string; eye: Named; interface: string; cidr: string; allowed: boolean }
  | { kind: "returned"; since: Date }
  /** A visitor that was in another network for the first time. */
  | { kind: "joined"; visitorSince: Date }
  /** The eyes that had seen it last, if it's only because nobody looks for it any more. */
  | { kind: "stale"; lastSeen: Date; unwatchedBy: Named[] }
  | { kind: "mac_conflict"; mac: string; spaces: Named[] }
  | { kind: "edited"; by?: string; fields: string[] }
  | { kind: "merged"; other: string }
  /** An alert that nobody got. */
  | { kind: "notification_failed"; channel: Named; error: string }
  | EyesDetail
  | Overrun
  /** Trouble with one of the message bus's streams. The type says which half is set. */
  | { kind: "bus"; stream: string; percent: number; subject: string; attempts: number }
  /** Nobody looks for floods on the message bus. Without a date, nobody ever has. */
  | { kind: "guard"; lastLooked?: Date }
  /** The firewall guard on a worker's host doesn't hold it back, in the worker's words, or does again: then there's no problem. */
  | { kind: "worker_guard"; worker: Named; problem: string; since?: Date }
  /** Everything has been refused to a worker for a day, on devices that had open ports. */
  | { kind: "shut_out"; worker: Named; devices: number; since: Date }
  /** Several devices had trouble while all of their ports were being tried. Without a network, they were in several. Without an end, they're left alone until somebody allows them again. */
  | { kind: "rounds_stopped"; cidr: string; worker: Named; devices: number; until?: Date }
  /** How much of what DHCP can give out in a network was taken. */
  | { kind: "dhcp_network"; network: string; taken: number; all: number; rangeId: string }
  /** Nobody tries every port of a device any more. It had trouble in the usual scans, or else so many times while that was being done. Without an end, it takes somebody to allow it again. */
  | { kind: "rounds_off"; usualScans: boolean; times: number; until?: Date }
  /** Many names were tried on one device within an hour, or one person's name on many devices: then there's an account. */
  | { kind: "guessing"; mac: string; names: number; account: string; devices: number; at: string; wifi: string }
  | { kind: "gear"; network: string; cause: string; gear: { address: string; name: string; why: string }[]; total: number; why: string; help: string }
  /** Ports of a switch that had next to no errors, and now have many. The worst come first, and only a few of them. */
  | { kind: "port_errors"; switch: Named; ports: { port: string; errors: number; damaged: number; since: Date }[]; total: number }
  /** A switch that gives nearly all the power that it has, or one that refuses it to somebody. */
  | { kind: "port_power"; switch: Named; units: PowerUnit[]; ports: string[]; total: number }
  /** A switch that nobody reads, because its login is kept back, or that's read again: then there's no reason. Without a switch, it's the event's device, such as a printer. */
  | { kind: "unread"; switch?: Named; why: string; help: string; since?: Date }
  /** Alert rules that don't work, or that work again: then they have no problem. */
  | { kind: "rule_trouble"; rules: { rule: Named; problem: string }[] }
  /** An eye or a worker that flooded the message bus. One of the two is set. */
  | { kind: "suspended"; eye?: Named; worker?: Named; until: Date; messages: number; bytes: number; heartbeats?: boolean; otherName?: boolean }
  /** Searches that don't work, or an index that had devices wrong: then there's no problem. */
  | { kind: "search_trouble"; problem: string; devices: number; missing: number; old: number; extra: number; again: number }
  /** A disk that Panoptes keeps its data on. The type says whether it fills up, or has room again. */
  | { kind: "disk"; holds: string[]; percent: number; urgent: boolean; daysLeft?: number; fastest: string; loudEyes: Named[] }
  /** Devices that are deleted by themselves. The type says whether they will be, from a day on, or were on that day, in UTC. */
  | { kind: "old_devices"; devices: number; at: Date }
  /** The type says whether it's another port, another VLAN or a port where it has never been. */
  | { kind: "moved"; move: Move }
  /** Another switch is on a port of this one now. */
  | ({ kind: "switch_on_port" } & SwitchOnPort)
  /** The type says whether it opened, closed, asks for no login or is on an uncommon port. */
  | { kind: "service"; place: ServicePlace }
  /** The names are empty for certificates without one. */
  | { kind: "cert_changed"; place: ServicePlace; from: string; to: string; expires?: Date }
  | { kind: "cert_expiring"; place: ServicePlace; name: string; expires?: Date }
  | PageChange
  | SiteChange
  | { kind: "hostkey_changed"; place: ServicePlace; from: string; to: string }
  /** The worst ones first. There can be more than are listed. */
  | { kind: "vulnerabilities"; worst: Vulnerability[]; total: number }
  /** The rule's name is the one it had then. There can be more matches than are listed. */
  | { kind: "rule_matched"; rule: Named; matches: RuleMatch[]; total: number };

/** A CVE as it was known at the time. */
export interface Vulnerability {
  passedOn?: boolean;
  id: string;
  /** Such as critical. Empty if nobody has said. */
  severity: string;
  /** How likely it is to be exploited in the next 30 days, from 0 to 1. */
  epss?: number;
  /** What has it, each once, such as "OpenSSH 9.6p1". */
  software: string[];
}

/** Where a service is. The protocol is empty if it's not known. */
export interface ServicePlace {
  passedOn?: boolean;
  /** It didn't say that it's closed. It only stopped answering, so there can be a firewall now. */
  silent?: boolean;
  ip: string;
  space: Named;
  port: number;
  transport: string;
  protocol: string;
}

/** There's too much of something from an eye. */
export interface Overrun {
  kind: "overrun";
  /** New devices, new addresses of known ones, what it overhears, what it sends about its own runs, or changes. */
  of: "new_devices" | "new_addresses" | "overheard" | "sent" | "changes";
  eye: Named;
  /** One of the eye's interfaces, or a switch that it reads. Neither if it's about the eye as a whole. */
  interface: string;
  device?: Named;
  /** It's about all of its interfaces together, and no single one has most of it. */
  everywhere: boolean;
  /** How many new devices, or addresses, there was no room for. */
  refused: number;
  /** Ahead of time: nothing has been dropped yet. */
  early: boolean;
  /** Who most of it came from, and how much, in percent. */
  loudest?: { mac: string; percent: number };
  /** How many changes there were in a day, and about how many hosts there are. */
  changes?: { count: number; hosts: number };
}

/** Eyes at one site that went offline, or came back, at about the same time. */
export interface EyesDetail {
  kind: "eyes";
  eyes: Named[];
  /** From before they went offline. */
  lastHeard?: Date;
  /** They went offline, and no other eye at the site was running either. */
  wholeSite: boolean;
  /** When these came back, the others at the site that didn't. */
  stillOffline: Named[];
}

// --- Channels ---

export type ChannelKind = ChannelSettings["target"]["kind"];

export interface ChannelSettings {
  name: string;
  /** One that's turned off keeps its subscriptions, and gets nothing. */
  enabled: boolean;
  target: Webhook | Email | Matrix | Chat;
}

export interface Webhook {
  kind: "webhook";
  url: string;
  /** Allows a URL that starts with http://. */
  plainHttp: boolean;
}

export interface Email {
  kind: "email";
  host: string;
  port: number;
  /** Encrypted from the start, or after asking for it. There's no third way. */
  security: "tls" | "starttls";
  /** Empty if the server takes messages from anyone. */
  username: string;
  from: string;
  recipients: string[];
}

export interface Matrix {
  kind: "matrix";
  /** The IDs of the rooms, all of which have to be encrypted. */
  rooms: string[];
  /** Whose devices can read the alerts. */
  allowedUsers: string[];
}

/** One channel in Slack or Teams. Its webhook's URL is all there is to it, and that's the secret. */
export interface Chat {
  kind: "slack" | "teams";
}

export interface Channel {
  /** What it is right now, to send back with an update. */
  revision?: string;
  id: string;
  settings: ChannelSettings;
  hasSecret: boolean;
  lastDelivered?: Date;
  /** Since when nothing has worked. Not set if the last delivery did. */
  failingSince?: Date;
  lastError: string;
  /** What to look into, although alerts are delivered. */
  warnings: string[];
}

export interface DeliveryFilter {
  state?: DeliveryState;
  channelId?: string;
}

export interface DeliveryPage {
  deliveries: Delivery[];
  /** Asks for older ones. Not set on the last page. */
  next?: string;
}

/**
 * Failed was given up on. Cancelled is for a channel, or somebody on it, that was removed before
 * the alert got there.
 */
export type DeliveryState = "waiting" | "delivered" | "failed" | "cancelled";

/** One alert on its way to one place, such as a recipient or a room. */
export interface Delivery {
  alertId: string;
  channel: Named;
  /** Empty if the channel only has one. */
  target: string;
  title: string;
  /** It sums up many events. */
  digest: boolean;
  state: DeliveryState;
  created: Date;
  /** When it's tried next. Only set while it's waiting. */
  next?: Date;
  attempts: number;
  /** What the other side answered. 0 if it didn't. */
  statusCode: number;
  error: string;
}

// --- Subscriptions ---

export interface Notifications {
  /** By name. */
  channels: Channel[];
  /** Every trigger there is, in the order to show them. */
  triggers: Trigger[];
}

/** Something that people can be told about. */
export interface Trigger {
  /** What it is right now, to send back with an update. */
  revision?: string;
  /** Such as new_device. It may be one that this app doesn't know. */
  id: string;
  /** What to call it, such as "New device". */
  name: string;
  /** The alert rule that it belongs to. Not set for the ones that are built in. */
  ruleId?: string;
  /** Whether devices that make up their MAC addresses can be told apart. */
  perDevice: boolean;
  /** Who's told. */
  to: Subscription[];
  /** Whether it can also go off when a device goes from one access point to another. */
  hasRoaming?: boolean;
  /** Whether each subscription is for certain switch ports, and needs some. */
  hasPorts?: boolean;
}

export interface Subscription {
  channelId: string;
  /** Not set for every site. Empty if the sites it was for are gone, so it's for none. */
  siteIds?: string[];
  /** What to do about devices that make up their MAC addresses, as phones do. */
  randomized: Randomized;
  /** Also when a device went from one access point to another. Only for a trigger that has that. */
  roaming?: boolean;
  /** Only for a trigger that's for ports. If there are none, their switches aren't read any more. */
  ports?: SubscriptionPort[];
}

export interface SubscriptionPort {
  /** Sent back for an existing watch even if the device link changes. */
  infrastructureDeviceId?: string;
  /** The switch's ID as a device. */
  switchId: string;
  /** Empty means the whole switch. */
  port: string;
}

/** Sum them up in a digest, alert about each one, or leave them out. */
export type Randomized = "digest" | "alert" | "ignore";

// --- Rules ---

export interface RuleSettings {
  name: string;
  /** A shared search. */
  searchId: string;
  /** Alert once for each match, when it's new, or again and again for as long as it's there. */
  mode: "new" | "every_time";
  /** How long to wait before the next alert about the same match. Only counts for every_time. */
  repeatHours: number;
  enabled: boolean;
  ignored: Ignored[];
}

/** An address and a port that a rule leaves alone. */
export interface Ignored {
  ip: string;
  /** 0 means all of them, and the device itself. */
  port: number;
  /** Where that is. Not set: the address in every address space. */
  space?: Named;
  /** Why, for whoever wonders later. */
  note: string;
}

export interface Rule {
  /** What it is right now, to send back with an update. */
  revision?: string;
  id: string;
  settings: RuleSettings;
  search: Named;
  /** What it's called among the triggers. */
  trigger: string;
  /** When the search last ran. Not set before the first time. */
  checked?: Date;
  /** How many matches there were then, without the ignored ones. */
  matches: number;
  /** When it last had something to alert about. */
  lastMatched?: Date;
  /** Why it doesn't work. */
  problem?: string;
  /** How many devices had more services than a search can see. It may miss some of theirs. */
  incomplete: number;
}

export interface Preview {
  /** Whether the matches are services. If not, they're devices. */
  services: boolean;
  /** How many there are, apart from the ignored ones. */
  matches: number;
  ignored: number;
  /** The first of them, the last seen first. */
  examples: RuleMatch[];
  /** The same as a rule's. */
  incomplete: number;
}

export interface RuleMatch {
  reading?: { label: string; value: string; observed: Date; restored?: Date };
  device: Named;
  /** Empty if the device has none. */
  ip: string;
  /** The address space that it's in, if that's known. */
  space?: Named;
  /** Only set for a service. */
  service?: { port: number; transport: string; protocol: string };
}
