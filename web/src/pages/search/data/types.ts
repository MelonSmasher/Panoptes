// What the search and device pages need from the server. The pages only know the SearchApi
// interface: server.ts asks the server, and sample/ answers with made-up devices.
//
// Offsets into text are in UTF-16 units, the way JavaScript counts.

import type { PageChange } from "../parts/PageChange";
import type { SiteChange } from "../parts/SiteChange";
import type { NotWatched } from "./watching";
import type { Contest } from "../parts/contest";
import type { TextRange } from "../../../text/untrusted";
import type { Behind, Connected, Location, Move, OwnWifi, SwitchOnPort, SwitchPorts, Waiting, WaitingFilter } from "./network";
import type { Vulnerability as FoundVulnerability } from "../../monitor/data/types";
import type { DeviceDays, Occupancy } from "./occupancy";
import type { AddressApi } from "./address";
import type { ManyApi, ManyChange } from "./many";
import type { Decision, SameDeviceApi } from "./same";
import type { Severity, VulnerabilityApi } from "./vulnerabilities";

export interface SearchApi extends VulnerabilityApi, SameDeviceApi, AddressApi, ManyApi, TagApi {
  /** Every filter that can be used now, in the registry's order. */
  filters(signal?: AbortSignal): Promise<Filter[]>;
  /** What a device can run, by name. */
  systems(signal?: AbortSignal): Promise<{ key: string; name: string }[]>;
  /** Reads a query without running it. A query with mistakes is an answer, not a failure. */
  parse(query: string, signal?: AbortSignal): Promise<ParsedQuery>;
  /** How many devices a query finds, and the most common values among them. */
  count(request: CountRequest, signal?: AbortSignal): Promise<Count>;
  /** One page of the devices a query finds, with everything count() returns. */
  search(request: SearchRequest, signal?: AbortSignal): Promise<SearchResult>;
  /** Fails with the code NotFound. A merged device's old ID finds the one it became. */
  device(id: string, signal?: AbortSignal): Promise<Device>;
  /** The device's document in the search index, as it is stored. */
  document(id: string, signal?: AbortSignal): Promise<Json>;
  /** What changed, newest first. The cursor comes from the page before. */
  timeline(id: string, cursor?: string, signal?: AbortSignal): Promise<TimelinePage>;
  /** One page of the devices that nobody has seen for long, the last one hidden first. They aren't in the index, so nothing else finds them. */
  hidden(request: { search: string; page: number; pageSize: number; visitors?: boolean }, signal?: AbortSignal): Promise<Hidden>;
  /** What would go if somebody deleted a device. For administrators. */
  previewDeletion(id: string, signal?: AbortSignal): Promise<Deletion>;
  /** Deletes it for good. Nothing brings it back, apart from an older backup if it doesn't say that it stays deleted. It fails if other devices are a part of it by now. */
  deleteDevice(id: string, parts: string[], ownershipRevision: string): Promise<{ staysDeleted: boolean; journalFailed: boolean }>;
  /** Changes what users may edit, and returns the device as it is now. */
  update(id: string, changes: DeviceChanges): Promise<Device>;

  /** The ports of a switch that's read, and what's on them. */
  switchPorts(id: string, signal?: AbortSignal): Promise<SwitchPorts>;
  /** Who is connected through an access point, and who was lately. */
  connected(id: string, signal?: AbortSignal): Promise<Connected>;
  /** Addresses that only become devices once a router says whose they are. */
  waiting(filter: WaitingFilter, signal?: AbortSignal): Promise<Waiting>;

  /** How full each range is. */
  occupancy(signal?: AbortSignal): Promise<Occupancy>;
  /** On which of the last 90 days a device was seen. */
  days(id: string, signal?: AbortSignal): Promise<DeviceDays>;

  /** When workers connect to a device to see what runs on it. */
  scans(id: string, signal?: AbortSignal): Promise<Scans>;
  /** Fails with FailedPrecondition if nothing can be scanned. The message says why. */
  scanNow(id: string): Promise<void>;
  /** Starts trying all 65,535 TCP ports of a device, a part at a time. */
  scanAllPorts(id: string): Promise<void>;
  /** Lets that happen again to a device that has stopped answering before. */
  allowAllPorts(id: string): Promise<void>;
  /** Ends the scan that's underway, and takes back what was asked for. */
  cancelScan(id: string): Promise<void>;
  /** Replaces all of the device's settings. */
  updateScans(id: string, settings: ScanSettings, revision?: string): Promise<void>;
  /** Says that a port really is the device's, or takes that back. */
  setOwnPort(id: string, transport: Transport, port: number, own: boolean): Promise<void>;
  /** Whether pictures of its VNC screens may be taken. A no deletes them. */
  allowVnc(id: string, allowed: boolean): Promise<void>;
  /** The same for its cameras, whatever is said for all of them. */
  allowCamera(id: string, allowed: boolean, retryOnly?: boolean): Promise<void>;

  /** Breaks down what a query finds by one to three filters. */
  report(request: ReportRequest, signal?: AbortSignal): Promise<FacetReport>;
  /** Where to download everything that a query finds, up to SearchResult.exportLimit. */
  exportUrl(request: ExportRequest): string;

  /** Searches that are worth running again: the shared ones and the user's own, by name. */
  saved(signal?: AbortSignal): Promise<SavedSearch[]>;
  save(search: SavedSettings): Promise<SavedSearch>;
  /** Replaces everything that can be set. */
  updateSaved(id: string, search: SavedSettings, revision?: string): Promise<SavedSearch>;
  /** Fails with FailedPrecondition while an alert rule uses it. */
  deleteSaved(id: string): Promise<void>;
}

/** A tag that a device has because a rule's search finds it. */
export interface AutomaticTag {
  tag: string;
  ruleId: string;
  /** The rule's search. */
  query: string;
  since: Date;
  /** It doesn't have the tag, because somebody has said so. */
  declined: boolean;
  /**
   * For how long the search has looked for it and not found it, in milliseconds. It has the tag until that's a week. If somebody
   * has changed the search, and nobody can tell yet whether that finds it, it's a week already.
   */
  missed: number;
}

export interface TagApi {
  /** Says that a device never gets a rule's tag, or that it can again. */
  declineTag(ruleId: string, deviceId: string, declined: boolean): Promise<void>;
}

/** A change that somebody made to several devices at once. */
export interface Together {
  /** How many others there were. */
  others: number;
  change: ManyChange;
  /** It took back what somebody had done before. */
  undone: boolean;
}

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** Something with a name and an ID, such as a site. A query takes either. */
export interface Named {
  id: string;
  name: string;
}

// --- Queries ---

/** What a term is about. Terms on anything but the device itself bind to one such object. */
export type Subject = "device" | "binding" | "service" | "location" | "vulnerability";

/** How a filter's values are written and compared: the types in package query. */
export type FilterType =
  | "keyword" | "exact" | "words" | "text" | "name" | "ref"
  | "int" | "float" | "bool" | "ip" | "net" | "mac" | "time" | "part" | "plain" | "everything";

export interface Filter {
  name: string;
  aliases: string[];
  subject: Subject;
  type: FilterType;
  doc: string;
  /** A value to show as an example. */
  example: string;
  /** Every value it takes, if there's a fixed set. */
  values: string[];
  /** Whether it takes <, <=, > and >=. */
  comparable: boolean;
  /** Whether its values can be counted, as facets. */
  facet: boolean;
}

export interface Issue extends TextRange {
  /** Stable, unlike the message. */
  code: string;
  message: string;
  /** How to fix it, if there's something to say. */
  hint?: string;
}

export interface Term {
  /** The term as a query would have it, such as -port:22. */
  text: string;
  /** The filter's name, or "" for free text. */
  filter: string;
  /** Set on a term that the user didn't write, such as the limit to recently seen devices. */
  implied: boolean;
  /** A bare word that's only about what the device is called here. In another alternative, it's what the service says. */
  called?: boolean;
}

/** One address, service or the like, and everything that has to be true of it. */
export interface QueryObject {
  subject: Exclude<Subject, "device">;
  terms: Term[];
  /** What it must have in turn, such as a service its vulnerabilities, and must not have. */
  present?: QueryObject[];
  absent?: QueryObject[];
}

/** One way for a device to match. All of it has to hold. */
export interface Alternative {
  device: Term[];
  present: QueryObject[];
  absent: QueryObject[];
}

export interface ParsedQuery {
  /** The query written out in full. Running it again always means the same. Empty if there are errors. */
  normalized: string;
  alternatives: Alternative[];
  /** What to add terms to, so that it goes on leaving out the same. An older server doesn't say, and nor does the sample. */
  toNarrow?: string;
  /** Errors keep the query from running. Warnings don't. */
  errors: Issue[];
  warnings: Issue[];
}

export interface FacetRequest {
  filter: string;
  size: number;
}

export interface Facet {
  filter: string;
  /** Most common first. Values are spelled the way a query spells them. */
  buckets: { value: string; devices: number; /** Of software and web technologies. Not set if there's none. */ logo?: string }[];
}

export interface CountRequest {
  query: string;
  facets: FacetRequest[];
}

export interface Count {
  parsed: ParsedQuery;
  /** Zero if the query has errors. */
  devices: number;
  facets: Facet[];
}

export interface SearchRequest extends CountRequest {
  /** Starts at 1. */
  page: number;
  pageSize: number;
}

export interface SearchResult extends Count {
  hits: Hit[];
  /**
   * The last page that can be asked for. Lower than the count suggests when the index stops
   * short of the end.
   */
  lastPage: number;
  /** Set when the query was only an IP address, and exactly one device holds it. */
  onlyHolder?: string;
  /** Set when it was an IP address that nobody has now, and exactly one switch has it in the name of an interface. */
  namedBy?: string;
  /** How many devices a download has at most. */
  exportLimit: number;
  /** What's called just what somebody typed comes first, then what begins like that. Otherwise it's the last seen. */
  namesFirst?: boolean;
}

// --- Saved searches ---

export interface SavedSettings {
  name: string;
  description: string;
  /** As it was typed. */
  query: string;
  /** Everybody can see it. Otherwise only its owner can. */
  shared: boolean;
  /** It's a tile on the home page: on everybody's if it's shared, or else on the owner's. */
  tile: boolean;
}

export interface SavedSearch {
  /** What it is right now, to send back with an update. */
  revision?: string;
  id: string;
  settings: SavedSettings;
  /** What to run. It's written out in full, so it goes on meaning the same. */
  normalized: string;
  /** Who saved it. Not set if it came with the installation. */
  owner?: Named;
  /** Whether the user may change it. */
  editable: boolean;
  /** How many alert rules use it. */
  alertRules: number;
  /** What's wrong with it now, though it was fine once. */
  problem?: string;
}

// --- Reports and downloads ---

export interface ReportRequest {
  query: string;
  /** One to three, each only once. */
  filters: string[];
  /** How many values to list for each. */
  size: number;
}

export interface FacetReport {
  parsed: ParsedQuery;
  devices: number;
  /** Not set if the query has mistakes. */
  breakdown?: Breakdown;
}

/**
 * Devices by the values they have for a filter. A device can have several values, or none, so the
 * numbers needn't add up.
 */
export interface Breakdown {
  filter: string;
  /** The most common first, except for times, which are in their own order. */
  rows: BreakdownRow[];
  /** There are more values than these. */
  more: boolean;
}

export interface BreakdownRow {
  /** As a query has it. For a time, it's when a stretch starts. Empty if it's everything before its end. */
  value: string;
  /** For a time, when the stretch ends. Empty if it's everything from its start on. */
  until?: string;
  devices: number;
  /** Finds these very devices. */
  query: string;
  /** The same devices by the next filter. */
  parts?: Breakdown;
}

export interface ExportRequest {
  query: string;
  format: "csv" | "json";
  /** One row for each device, or for each service that the query is about. */
  per: "device" | "service";
}

// --- Devices ---

/**
 * Provisional devices are known only by an address, because nothing has seen their MAC. Retired
 * ones are out of the inventory: no search finds them, but old links lead to them.
 */
export type Status = "active" | "stale" | "provisional" | "retired";

/** Who probably made a device, going by an address that's one bit away from one of theirs. */
export interface ProbableMaker {
  name: string;
  /** What else speaks for it, such as title or upnp.manufacturer. */
  sign: string;
  /** What the device said there. */
  said: string;
}

export interface Hit {
  readingSummary?: string[];
  id: string;
  /** The primary hostname, or the name a user gave it. */
  name?: string;
  status: Status;
  site?: Named;
  /** One for each company that registered one of its MAC addresses. */
  vendors: string[];
  /** Who probably made it, if that isn't certain. Never one that's in vendors as well. */
  probableVendors: string[];
  /** False for one with a probable maker: its address isn't made up then, only changed. */
  randomized: boolean;
  /** What kind of device it is, such as "printer". Not set if nobody knows. */
  type?: string;
  /** Who made it, which model it is and what it runs, as it says itself. */
  facts: HitFacts;
  /** A service's version has a known vulnerability, or may have it, and nobody has suppressed that. */
  hasVuln: boolean;
  /**
   * The worst of those that the versions have for sure: one that's known to be exploited, if there's any.
   * Not set if all of them are only possible.
   */
  worstVulnerability?: { id: string; severity: Severity; exploited: boolean };
  /** The vulnerabilities that the query names, as this device has them, in the query's order. The worst one is often another. */
  asked: AskedVulnerability[];
  macs: string[];
  /** What users tagged it with. */
  tags: string[];
  /** What Panoptes tagged it with, because of its services. Nobody can change those. */
  ruleTags: string[];
  /** Who has it or mainly uses it, whose it is, and how many use it. Only administrators get to see that. Not set if nobody has signed in on it. */
  person?: string;
  /** Their full name, if a directory has said it. */
  personFullName?: string;
  ownership?: "company" | "personal" | "unknown";
  use?: string;
  firstSeen: Date;
  lastSeen: Date;
  /** Set if nobody is looking for it. Then it only counts as active because nobody would notice that it's gone. */
  notWatched?: NotWatched;
  /** Set if it only counts as here because a router still has its address: when anybody else saw it for the last time. */
  remembered?: Date;
  /** It arrived in the last 24 hours, and wasn't just there when its network was first looked at. */
  isNew: boolean;
  /** Only routers know it, at an address on the internet: it's most likely the internet provider's. */
  notOurs?: boolean;
  /** Those the query asked for come first. The server stops after a few. */
  addresses: { ip: string; space: Named; lastKnown: boolean; contested: boolean; matched: boolean }[];
  /** How many addresses the device has in all. */
  addressCount: number;
  /** Where it's plugged in, or was when it was last seen. The one that matched comes first. */
  locations: { switch: Named; port: string; vlan?: number; matched: boolean; behind?: Behind; /** As in PortRef. */ somewhereBehind?: boolean }[];
  /** The services that matched come first. The server stops after a few. */
  services: ServiceHit[];
  /** How many services the device has in all. */
  serviceCount: number;
  /** The ports that a worker found open, in order. */
  open: OpenPort[];
  /** How many more there are than those. */
  moreOpen: number;
  /** Where the bare words are that somebody searched for, if the rest doesn't show it. */
  found?: FoundWord[];
}

/** A name, a MAC address or a part of a note, with the word that was found in it. */
export interface FoundWord {
  place: "name" | "note" | "mac" | "maker" | "model" | "port";
  text: string;
  mark?: TextRange;
}

export interface AskedVulnerability {
  id: string;
  exploited: boolean;
  /** How many services have it as far as their version tells, and how many only may. */
  likely: number;
  possible: number;
  /** Those services, the likely ones first. The server stops after a few. */
  places: { port: number; product: string; version: string; likely: boolean }[];
}

export interface OpenPort {
  port: number;
  transport: string;
  /** The query found a service there. */
  matched?: boolean;
  /** The worst thing that's wrong there. */
  wrong?: "exploited" | "login" | "certificate";
}

export interface ServiceHit {
  service: Service;
  matched: boolean;
  /** The words that were found, as ranges in the service's data. */
  marks: TextRange[];
}

export interface Service {
  /** A reverse proxy passed on this answer. The software may run elsewhere. */
  passedOn?: boolean;
  /** The name that a web server was asked by, if its address alone got no page. */
  askedAs?: string;
  /** How many sites a web server has besides that one. */
  otherSites?: number;
  /** What a web server has for each of its names. Only on the device's page, and not set if there's nothing. */
  sites?: WebSite[];
  /** Unique within the device. */
  key: string;
  port: number;
  transport: string;
  protocol: string;
  /** passive if it was overheard, active if it was found by probing. */
  source: string;
  /** The banner. */
  data: string;
  /** The software behind it, and which version. Not set if it doesn't say. */
  product?: string;
  version?: string;
  /** Set if it serves web pages. */
  page?: Page;
  /** Set if it uses TLS and showed a certificate. */
  certificate?: Certificate;
  /** What its web page looked like. */
  screenshot?: Screenshot;
  /** Set if anyone who can reach it can read what it holds, because it asks for no login. */
  noLogin: boolean;
  /** Set if only the version of TLS that was agreed on is known, because nobody tried whether it takes others too. */
  otherTlsUntried?: boolean;
  /** How many other devices have the same SSH host key. Not set if there are none. */
  sameKey?: number;
  /** What the device keeps count of by itself, such as a printer's toner. Not set if there's nothing. */
  readings?: { read: Date; list: Reading[] };
  /** The address that it was found at. Not set if it was overheard. */
  ip?: string;
  /** Filters and values that describe the service further, such as mdns.name. In registry order. */
  fields: FilterValue[];
  firstSeen: Date;
  lastSeen: Date;
  /** The logo of its software. Not set if there's none. */
  logo?: string;
  /** What its page is made with. Only on the device's page, and not set if nothing is known of that. */
  technologies?: Technology[];
}

/** Something that a web page is made with. */
export interface Technology {
  name: string;
  /** Not set if the page doesn't say. */
  version?: string;
  /** Such as JavaScript libraries. Not set if nobody knows. */
  kind?: string;
  logo?: string;
}

/** What a web server has for one name. */
export interface WebSite {
  name: string;
  secure: boolean;
  status: number;
  /** Not set if it has none. Whoever made the page chose it. */
  title?: string;
  /** Not set if it doesn't redirect. */
  leadsTo?: string;
  certificateExpires?: Date;
  certificateForAnother: boolean;
  /** The server has the same error for a name that nobody has. So it's no site, or its server doesn't answer. */
  noSite?: boolean;
  /** The other addresses that have it, and whose they are if they aren't this device's. */
  alsoAt: { ip: string; device?: Named }[];
}

/** A number that a device keeps itself, and what it calls that. Without one, it only knows that there's some left. */
export interface Reading {
  kind: "supply left" | "waste full" | "pages printed";
  name: string;
  value?: number;
}

/** A filter, and a value that finds this. */
export interface FilterValue {
  filter: string;
  value: string;
}

/** The page at "/" of a web server. */
export interface Page {
  status: number;
  /** Not set if it has none. */
  title?: string;
  /** Where it sends whoever asks for it, if it's to another server. */
  location?: string;
}

/** A picture of a web page. Whoever made the page chose what's in it. */
export interface Screenshot {
  /** Where the picture is, on this server. */
  url: string;
  taken: Date;
  /** The words in it, as well as a machine could read them. Empty if it found none. */
  text: string;
}

/** What a server shows to prove who it is. Nobody has checked whether to believe it. */
export interface Certificate {
  /** Who it's for, the common name first. */
  names: string[];
  /** Who signed it. Empty if it doesn't say. */
  issuer: string;
  selfSigned: boolean;
  expired: boolean;
  /** From when until when it's good. Not set if that isn't known. */
  issued?: Date;
  expires?: Date;
}

/** Who said something, how they knew, and for how long they've been saying it. */
export interface Report {
  /** Such as "arp_sweep", "dhcp" or "rdns". */
  method: string;
  /** The eye that reported it, or for the methods that start with snmp_, the switch. */
  eye: Named;
  firstSeen: Date;
  lastSeen: Date;
}

/** What goes with a device, in numbers. */
export interface Deletion {
  ownedAddresses: string[];
  partNames: string[];
  inUse: boolean;
  ownershipRevision: string;
  name: string;
  firstSeen: Date;
  lastSeen: Date;
  /** The IDs of devices that were made one with it. They all go. */
  parts: string[];
  /** It's a network device in the settings, so it can't be deleted. */
  inSettings: boolean;
  /** It was seen within the last day, so it will probably be back as a new one. */
  hereLately: boolean;
  /** A restore can bring it back, because an older backup can have it as one with a device that stays. */
  returns: boolean;
  addresses: number;
  services: number;
  screenshots: number;
  events: number;
  alerts: number;
  /** Conflicts in the timelines of others that name it. */
  mentions: number;
}

export interface Hidden {
  devices: HiddenDevice[];
  /** On all pages. */
  total: number;
  lastPage: number;
  /** How many visitors fit, whether or not they were asked for. Those are hidden after a day. */
  visitors: number;
}

export interface HiddenDevice {
  id: string;
  name: string;
  /** The one in its name, if it has one there. */
  mac?: string;
  vendor?: string;
  randomized: boolean;
  /** The last one that it had. */
  ip?: string;
  space?: Named;
  lastSeen: Date;
  hidden: Date;
}

export interface Device {
  readings?: DeviceReading[];
  id: string;
  /** The primary hostname, or the name a user gave it. */
  name?: string;
  status: Status;
  site?: Named;
  firstSeen: Date;
  lastSeen: Date;
  /** Since when lists and the search leave it out, if they do. */
  hidden?: Date;
  /** When it's deleted by itself at the earliest, if nobody sees it until then. Unset if it isn't. */
  goes?: Date;
  /** Administrators can delete devices here: somebody has turned that on. */
  deletable?: boolean;
  /** The same as a Hit's. */
  isNew: boolean;
  /** What users can change. */
  edits: DeviceEdits;
  /** What Panoptes tagged it with. Never part of the edits: saving one would make it the user's. */
  ruleTags: string[];
  /** Those of them that are from a rule that somebody has made, and those that it doesn't get because somebody has said so. */
  automaticTags: AutomaticTag[];
  kind: Kind;
  /** Who made it, which model it is and what it runs, as it says itself. */
  facts: Facts;
  /** Vendor and randomized belong to the address, because a merged device may have several. */
  macs: { mac: string; vendor?: string; /** What people call the vendor, if its parts are in others' devices. */ partBy?: string; probably?: ProbableMaker; randomized: boolean; reports: Report[] }[];
  /** Every address it has held, open ones first and then the latest. */
  bindings: Binding[];
  /** The primary one first. A name that a user set has no reports. */
  hostnames: { name: string; primary: boolean; reports: Report[] }[];
  /** The filters under dhcp., with their values. */
  dhcp: { filter: string; value: string }[];
  services: Service[];
  /** Where it's plugged in, and then where it was before that, the latest first. */
  locations: Location[];
  /** It's a switch, a router or an access point that's read, so switchPorts() has its ports. */
  polled: boolean;
  /** It's an access point, so connected() has who's connected through it. */
  accessPoint?: boolean;
  /** What it says its Wi-Fi is called, if it's an access point that's read. */
  wifiNames?: string[];
  /** It can have others that it hasn't said. */
  moreWifiNames?: boolean;
  /** Not set if no sign-in server has ever reported one. */
  ownWifi?: OwnWifi;
  /** Since when it's a visitor: it has only been seen in networks for visitors. */
  visitorSince?: Date;
  /** When a visitor was in another network for the first time. */
  joined?: Date;
  /** Set if it only counts as here because a router still has its address: when anybody else noticed it last. */
  remembered?: Date;
  /** Only routers know it, at an address on the internet: it's most likely the internet provider's. */
  notOurs?: boolean;
  /** Set if it only counts as here because none of those who saw it last is looking any more. */
  notWatched?: NotWatched;
  /** Set if it's only gone because nobody looks for it any more: the eyes that had seen it last. It may still be there. */
  unwatchedBy: Named[];
  /** Addresses at which one eye sees this device and another one doesn't, the newest first. */
  disputes: Dispute[];
  /** Addresses that it and another device use in turns right now. */
  shared?: SharedAddress[];
  /** Set for a router, for example, that answers for others or repeats what they announce. The latest first. */
  speaksForOthers: SpeaksForOthers[];
  /** Not set if searches and alert rules have everything about it. */
  searchGap?: SearchGap;
}

/** A machine whose word about others isn't taken for theirs. */
export interface SpeaksForOthers {
  /** It answers ARP for many addresses, or repeats what others announce over mDNS or SSDP. */
  how: "answers" | "repeats";
  /** Not set if there's no device with this MAC. */
  device?: Named;
  mac: string;
  eye: Named;
  /** The range that was swept, or the eye's interface. Empty if the range is gone. */
  where: string;
  /** How many it answered for in that sweep. */
  addresses: number;
  last: Date;
}

/** An address that two devices use in turns. */
export interface SharedAddress {
  ip: string;
  space: Named;
  other: Named;
  /** This device keeps it. Otherwise, the other one does. */
  hasIt: boolean;
}

/** Two eyes that contradict each other about an address, or two switches that one eye reads. It stays with the device that had it. */
export interface Dispute {
  ip: string;
  space: Named;
  /** It's this device's. Otherwise, this one was seen there and didn't get it. */
  hasIt: boolean;
  /** The other device. Not set if the other eye only says that this one isn't there, or if a gateway has it. */
  other?: Named;
  /** The address belongs to a virtual gateway, and not to a device. */
  gateway: boolean;
  /** Who sees this device there, and who the other one. The same eye for two switches that it reads. */
  eye: Named;
  otherEye: Named;
  since: Date;
}

/**
 * What the search doesn't have of a device. "some": there's more than it can hold. "details": it was
 * refused, and is there without its services and names. "all": that was refused too.
 */
export type SearchGap = "some" | "details" | "all";

export interface Binding {
  ip: string;
  space: Named;
  from: Date;
  /** When it ended. Not set while the device holds the address. */
  to?: Date;
  /** Set while another device is using the same address. */
  contested: boolean;
  reports: Report[];
}

/** What kind of device something is, and why. */
export interface Kind {
  /** What counts: what a user says, or else the rules. Empty if nobody knows. */
  type: string;
  /** What the rules say. Empty if they aren't sure enough. */
  workedOut: string;
  /** How sure they are, from 0 to 1. */
  confidence: number;
  /** The rules that fitted, the strongest first. What they saw is text from the device. */
  reasons: { rule: string; type: string; because: string[]; overruled: boolean; why: string }[];
}

/** Something that's known about a device. Mostly it's text from the device. */
export interface Fact {
  /** For a system, its name, such as "Cisco IOS". Empty if there are several. */
  value: string;
  /** The units of a stack aren't all the same: these are the values that they have. For a system, it says two different things. */
  several: string[];
  /** It isn't certain. */
  probably: boolean;
  /** When it last said or showed that, if it's known. */
  readAt?: Date;
  /**
   * How it's known: somebody here has said so, Active Directory has it, it says so itself, only a scan of its ports shows it, or its MAC address does. A port isn't the
   * device's word: it can be a container's, or another machine's.
   */
  from: "person" | "directory" | "itself" | "ports" | "address";
  /** What speaks for it, and for something else, the strongest first. type is what it says there. */
  reasons: Kind["reasons"];
}

export interface System extends Fact {
  support?: { end: string; ended: boolean; paidUntil?: string; regularEnded?: boolean; allEditions?: boolean; probable: boolean };
  /** Never changes, unlike the name. */
  key: string;
  version: string;
  /** What it's built on, by name, and its version. Empty if it didn't say. */
  builtOn: string;
  builtOnVersion: string;
  /** It's a product line, and goes before the type: "UniFi switch". Nobody calls the system that. */
  product: boolean;
}

export interface Virtual extends Fact {
  /** The server's word for what it runs on, "other" if nobody knows, or "no". */
  key: string;
  /** It's certainly one, and only probably on that. If probably is set, it's not even certain that it's one. */
  onProbably: boolean;
}

export interface ReverseProxy extends Fact {
  /** The server's word for the software, "other" if nobody knows, or "no". Empty if there are several. */
  key: string;
}

/** What's known about a device besides its type. Whatever isn't known isn't set. */
export interface Facts {
  maker?: Fact;
  model?: Fact;
  firmware?: Fact;
  /** What it tells the switch that it's plugged into. */
  serial?: Fact;
  /** What its owner calls it, such as the number on a sticker, as it tells that switch. */
  asset?: Fact;
  system?: System;
  /** Set if it's a virtual machine, or if somebody has said that it's none. The value is what it runs on. */
  virtual?: Virtual;
  /** Set if it answers for others, or if somebody has said that it doesn't. The value is the software. */
  reverseProxy?: ReverseProxy;
  /** As in a result. */
  logo?: string;
}

/** The short form of them, in a result. */
export interface HitFacts {
  reverseProxy?: Pick<ReverseProxy, "value" | "several" | "probably" | "key">;
  maker?: Pick<Fact, "value" | "several" | "probably">;
  model?: Pick<Fact, "value" | "several" | "probably">;
  system?: Pick<System, "value" | "several" | "probably" | "key" | "version" | "product">;
  virtual?: Pick<Virtual, "value" | "several" | "probably" | "key" | "onProbably">;
  /** The address of a logo for it, from the folder of whoever runs Panoptes. It can be of what the device probably is. */
  logo?: string;
}

export interface DeviceEdits {
  /** What it is right now, to send back with an update. */
  revision?: string;
  /** Replaces the hostname everywhere. Empty for none. */
  name: string;
  tags: string[];
  notes: string;
  /** Marks a device that is supposed to be there. */
  known: boolean;
  /** The kind of device that a user says it is. Empty if it's left to the rules. */
  type: string;
  /** The same for who made it, its model, and the key of what it runs. */
  maker: string;
  model: string;
  system: string;
  /** What it runs on, "other", or "no" if it's no virtual machine. */
  virtual: string;
  /** With what it answers for others, "other", or "no" if it doesn't. */
  reverseProxy: string;
}

/** tags replaces all of them, for a server that doesn't know about adding and removing. Such a one sends no revision either. */
export type DeviceChanges = Partial<DeviceEdits> & { addTags?: string[]; removeTags?: string[]; disk?: { token: string; hidden: boolean } };

export interface TimelinePage {
  entries: TimelineEntry[];
  /** Asks for older entries. Not set on the last page. */
  next?: string;
}

export type TimelineEntry = { at: Date } & (
  /** Since is set if it had been a visitor before, and this is the first time that it was in another network. */
  | { kind: "appeared"; visitorSince?: Date }
  /** Who had seen it last, if it's only because nobody looks for it any more. */
  | { kind: "went_stale"; unwatchedBy: Named[] }
  /** Open ports that a round over all of them came across, and nobody had looked at before. The first ones by number, and how many there are. */
  | { kind: "ports_found"; ports: { port: number; protocol: string; label: string }[]; total: number }
  /** The time is when it came back, and since is when it was last seen before that. */
  | { kind: "returned"; since: Date }
  | { kind: "address_gained"; ip: string; space: Named }
  | { kind: "address_lost"; ip: string; space: Named }
  | ({ kind: "address_contested"; ip: string; space: Named } & Contest)
  /** An empty name is none at all. */
  | { kind: "hostname_changed"; from: string; to: string }
  /** From is empty if it wasn't known before. */
  | { kind: "classified"; from: string; to: string }
  | { kind: "whose"; ownership: string; before: string; account: string; accountBefore: string }
  | { kind: "service_started"; protocol: string; port: number; transport: string; label?: string }
  /** A silent one didn't say that it's closed. It only stopped answering. */
  | { kind: "service_ended"; protocol: string; port: number; transport: string; label?: string; silent?: boolean }
  | { kind: "edited"; by?: string; fields: string[]; together?: Together }
  | { kind: "merged"; other: string }
  /** Somebody said so, or took it back. The other one has no ID if it's a part of this one. */
  | { kind: "decided"; what: Decision["what"] | "merged_into"; other: Named; by?: string; undone: boolean; itself?: boolean }
  | { kind: "retired" }
  /** Its versions turned out to have these, they were found to be exploited, or have become likely to be. */
  | { kind: "vulnerable" | "exploited" | "likely_exploited"; worst: FoundVulnerability[]; total: number }
  | (PageChange & { before?: string })
  | SiteChange
  | { kind: "moved" | "vlan_changed" | "new_on_port"; move: Move }
  /** Only on the page of the switch with the port. */
  | ({ kind: "switch_on_port" } & SwitchOnPort)
);

// --- Scans ---

export interface ScanSettings {
  /** No worker connects to it. */
  off: boolean;
  /** 0 is as often as other devices. */
  everyHours: number;
  /** Every TCP port is tried, and not only the usual ones. */
  allPorts: boolean;
}

export type ScanState = "planned" | "underway" | "off" | "no_address" | "excluded" | "no_worker" | "no_worker_at_site" | "unsettled" | "not_ours" | "too_far" | "range_off" | "visiting";

/** How it stands with scanning a device in one address space. */
export interface Scan {
  space: Named;
  state: ScanState;
  /** Set if it's planned. In the past, it means that the scan is in the queue. */
  due?: Date;
  /** There's another one after the one that's underway, because somebody asked for it. */
  again: boolean;
  /** Someone has cancelled it, and the worker hasn't stopped yet. */
  cancelled: boolean;
  /** Why the worker asked it nothing on top of the usual, such as its model. Not set if it could have. */
  notAsked?: { why: "machine" | "unclassified" | "address" | "ports" | "other"; ip: string };
  last?: LastScan;
  /** It's planned, and who will do it isn't there. */
  waitsFor?: { worker?: Named; heard?: Date; guard?: boolean };
  /** Addresses at other sites, which aren't scanned. */
  elsewhere?: { ip: string; site?: Named }[];
  /** Where the device is, if every worker is only for other sites. Not set if nobody knows. */
  nobodyAt?: Named;
  /** Whole-block TCP port coverage and eligibility in this address space. */
  blocks?: BlockCoverage;
}

export interface BlockCoverage {
  enabled: boolean;
  triedPorts: number;
  totalPorts: number;
  complete: boolean;
  /** Coverage relied on a refused port rather than an open port, so it couldn't be checked. */
  unchecked: boolean;
  lastRoundEnded?: Date;
  estimatedDone?: Date;
  targetIp: string;
  whyNot: string;
  blocker?: Named;
  /** An administrator can take back why not. */
  mayAllow: boolean;
  manualRunning: boolean;
  udpAsked: number;
}

export interface LastScan {
  finished: Date;
  /** One that was cut short didn't get to every port. One that was refused connected to nothing: either left has why, or it came too late to start. One that was cancelled ended before every port was tried. */
  outcome: "complete" | "cut_short" | "refused" | "cancelled";
  /** Somebody cancelled it. If it's complete all the same, it was done by then. */
  cancelled: boolean;
  /** In how many scans in a row the device stopped answering in the middle, up to this one. */
  stopped: number;
  /** The addresses that the worker left alone, and why. */
  left: LeftAlone[];
  /** Nothing answered at all, not even to say that a port is closed. That isn't the same as no open ports. */
  silent: boolean;
  /** Not set if it isn't known any more. */
  worker?: Named;
}

export interface LeftAlone {
  ip: string;
  /** Other is one that this app doesn't know. */
  why: "excluded" | "forbidden" | "unreachable" | "too_far" | "guarded" | "other";
}

/** A machine's port that refused the last look, most likely because somebody else was connected. */
export interface BusyPort {
  ip: string;
  port: number;
  since: Date;
  last: Date;
}

export interface Scans {
  /** What it is right now, to send back with an update. */
  revision?: string;
  settings: ScanSettings;
  scans: Scan[];
  inPlace: InPlace[];
  /** If the device is a router: what may be answered in place of the devices in its networks. */
  forNetworks: InPlaceForNetwork[];
  ownPorts: OwnPort[];
  busy: BusyPort[];
  /** Set if the device has VNC, or somebody has decided about pictures of its screen. */
  vnc?: Vnc;
  /** The same for cameras, which are the ports with RTSP. */
  cameras?: Cameras;
}

/** How it stands with pictures of a device's cameras. */
export interface Cameras {
  /** This installation takes none. */
  unavailable: boolean;
  /** What counts for this device. */
  allowed: boolean;
  /** Who has decided that for this device. Not set if it's as for all of them. */
  by?: Named;
  at?: Date;
  ports: number[];
  looks: CameraLook[];
}

/** What came of asking a camera for a picture the last time. */
export interface CameraLook {
  space: Named;
  port: number;
  outcome: "seen" | "login" | "no_stream" | "no_decoder" | "unknown_format" | "failed";
  /** Such as H.264. */
  codec: string;
  at: Date;
}

/** How it stands with pictures of a device's VNC screens. */
export interface Vnc {
  /** This installation takes none. */
  unavailable: boolean;
  allowed: boolean;
  /** Who said so last. */
  by?: Named;
  at?: Date;
  ports: number[];
  looks: VncLook[];
}

/** What came of the last look at a VNC screen. */
export interface VncLook {
  space: Named;
  port: number;
  outcome: "seen" | "password" | "turned_away" | "failed";
  /** What the server said when it turned us away. */
  reason: string;
  width: number;
  height: number;
  at: Date;
  /** The port didn't answer any more at the first scan after it. */
  gone: boolean;
}

export type Transport = "tcp" | "udp";

/** A port that may be answered by something in between, because an address that nobody has gave the same answer. */
export interface InPlace {
  ip: string;
  transport: Transport;
  /** 0 is every TCP port that takes connections and says nothing. */
  port: number;
  /** Empty if it isn't known. */
  protocol: string;
  since: Date;
  /** When an address that nobody has last gave the same answer. */
  last: Date;
  /** It's still among the services, as it was before. */
  listed: boolean;
}

export interface InPlaceForNetwork {
  network: string;
  transport: Transport;
  port: number;
  protocol: string;
  /** At how many addresses that devices have. */
  addresses: number;
}

/** A port that somebody has said is really the device's. */
export interface OwnPort {
  transport: Transport;
  port: number;
  by: Named;
  at: Date;
}

export interface DeviceReading {
  diskToken?: string;
  hidden?: boolean;
  kind: string;
  object: string;
  sequence: bigint;
  onBattery: boolean;
  percent?: number;
  label: string;
  value: string;
  at: Date;
  stale: boolean;
  other: boolean;
  /** What it counts as in a search, such as toner or ink. */
  measure?: string;
}
