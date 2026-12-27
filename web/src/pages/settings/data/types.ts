// What the settings need from the server. The pages only know the SettingsApi interface:
// server.ts asks the server, and sample/ remembers changes until the page is reloaded.

import type { SignInApi } from "./signIn";
import type { TagRuleApi } from "./tagRules";
import type { ManyUndone } from "../../search/data/many";
import type { Identity, Link, Role } from "../../../auth/auth";
import type { Decided, Decision } from "../../search/data/same";
import type { DeviceReading, Named, SpeaksForOthers } from "../../search/data/types";

export type { Decision, Named, Role, SpeaksForOthers };

/** Every call takes an administrator, unless it says otherwise. */
export interface SettingsApi extends TagRuleApi, SignInApi {
  users(signal?: AbortSignal): Promise<User[]>;
  /** People who have signed in through the provider, and that nobody here knows yet. The newest first. */
  waiting(signal?: AbortSignal): Promise<WaitingPerson[]>;
  /** Makes a user of somebody who's waiting. */
  letIn(id: string, role: Role): Promise<User>;
  /** Forgets them. If they try again, they wait again. */
  turnAway(id: string): Promise<void>;
  createUser(user: NewUser): Promise<User>;
  /** Ends the user's sessions too. */
  resetPassword(id: string, password: string): Promise<void>;
  /** What a user has made that still opens something, by kind, the newest first, and the names of the servers that they added. Those go on. */
  userAccess(id: string, signal?: AbortSignal): Promise<{ made: UserAccess[]; servers: string[] }>;
  /** The owner and the last administrator keep their role. Revokes some of what the user made at the same time, and returns what still works. */
  setUserRole(id: string, role: Role, revoke: string[], revision?: string): Promise<UserAccess[]>;
  /** What the directory says right now. Without a role, none of their groups gives them one. With atSignIn, there's nobody to ask, and only their next sign-in says. */
  roleByGroup(id: string, signal?: AbortSignal): Promise<{ role?: Role; group: string; atSignIn?: boolean }>;
  /** Leaves their role to their groups. It stays as it is until they sign in, or until the directory was asked twice. */
  leaveRoleToGroups(id: string, revision?: string): Promise<void>;
  /** Has somebody sign in with a password again, and ends their sessions. */
  removeLink(id: string, password: string, role?: Role, revision?: string): Promise<User>;
  /** Makes whoever is signed in the owner, as long as there's none. Somebody without a password chooses one, and signs in with it from then on. */
  becomeOwner(password?: string): Promise<User>;
  /** Shuts the user out right away, which can't be done to the owner or the last administrator. Revokes and returns as setUserRole does. */
  disableUser(id: string, revoke: string[]): Promise<UserAccess[]>;
  /** Lets a disabled user in again, with the password from before. */
  enableUser(id: string): Promise<User>;
  /** Takes a disabled user off the list for good, and revokes all that they made. */
  removeUser(id: string): Promise<void>;

  /** What was done, the newest first. */
  changes(filter: ChangeFilter, cursor?: string, signal?: AbortSignal): Promise<ChangePage>;
  /** Takes back a change to several devices, by its ID. */
  undoMany(batch: string): Promise<ManyUndone>;
  keys(signal?: AbortSignal): Promise<LookupKey[]>;
  createKey(key: NewLookupKey): Promise<CreatedKey>;
  /** For good, and right away. */
  revokeKey(id: string): Promise<void>;
  scriptKeys(signal?: AbortSignal): Promise<ScriptKey[]>;
  createScriptKey(key: NewScriptKey): Promise<CreatedScriptKey>;
  /** For good, and right away. */
  revokeScriptKey(id: string): Promise<void>;
  /** Lets one that's asleep be used again, or keeps one from falling asleep for as long as if it had just been used. */
  wakeScriptKey(id: string): Promise<ScriptKey>;

  /** Where the networks are. It's one call because there's little of it, and it refers to itself. */
  network(signal?: AbortSignal): Promise<Network>;

  createSite(site: SiteSettings): Promise<Site>;
  updateSite(id: string, site: SiteSettings, revision?: string): Promise<Site>;
  /** Fails with FailedPrecondition while the site has eyes or ranges. */
  deleteSite(id: string): Promise<void>;

  createSpace(name: string): Promise<Named>;
  updateSpace(id: string, name: string, revision?: string): Promise<Named>;
  /** Fails with FailedPrecondition once anything has been found there. */
  deleteSpace(id: string): Promise<void>;

  /**
   * Says how long one sweep would take if nothing answered, in seconds. 0 is never. Fails like
   * saving would if the range won't do. The ID is of the range that would change.
   */
  checkRange(range: RangeSettings, id?: string, signal?: AbortSignal): Promise<RangeCheck>;
  createRange(range: RangeSettings): Promise<Range>;
  /** The networks that routers know and no range has. Nothing is sent there before somebody adds one. */
  rangeOffers(signal?: AbortSignal): Promise<RangeOffers>;
  /** Stops offering a network, or takes that back. */
  dismissOffer(spaceId: string, cidr: string): Promise<void>;
  restoreOffer(spaceId: string, cidr: string): Promise<void>;
  updateRange(id: string, range: RangeSettings, revision?: string): Promise<Range>;
  /** What was found there stays, and goes stale. */
  deleteRange(id: string): Promise<void>;

  /** Says what's common at a site, or without one, wherever there's no other list. */
  setCommonPorts(siteId: string | undefined, ports: Ports, revision?: string): Promise<void>;
  /** Makes the site go by the list for every site again, and that one by what's built in. */
  resetCommonPorts(siteId: string | undefined, revision?: string): Promise<void>;

  /** Which switches, routers and access points it stops from being read. Fails if that's no network. */
  previewExclusion(cidr: string, spaceId: string, signal?: AbortSignal): Promise<StoppedSwitches>;
  /** Whether every TCP port is tried, what that takes, and who's left out. In short, it's only the first half, which is quick. */
  everyPort(brief: boolean, signal?: AbortSignal): Promise<EveryPort>;
  /** Fails with FailedPrecondition if this version doesn't have it. */
  setEveryPort(on: boolean): Promise<void>;
  setRangeEveryPort(rangeId: string, off: boolean): Promise<void>;

  createExclusion(exclusion: ExclusionSettings): Promise<Exclusion>;
  updateExclusion(id: string, exclusion: ExclusionSettings, revision?: string): Promise<Exclusion>;
  deleteExclusion(id: string): Promise<void>;

  /** Where DHCP servers can be heard, and which are. These three take an editor. */
  dhcp(signal?: AbortSignal): Promise<DhcpSegment[]>;
  /** Says that a server belongs on a network, whether or not anybody has heard it. */
  allowDhcpServer(at: Pick<DhcpSegment, "eye" | "interface">, server: string): Promise<DhcpServer>;
  removeDhcpServer(at: Pick<DhcpSegment, "eye" | "interface">, server: string): Promise<void>;

  /** Declares public address space as the organization's own, so that it can be scanned. */
  addOwned(cidr: string, note: string): Promise<OwnedNetwork>;
  removeOwned(cidr: string): Promise<void>;

  /** Says that the server has the right date. */
  confirmClock(day: string): Promise<void>;

  /** Says that MAC addresses that begin like this are given out here, and that no phone made them up. */
  addMacBlock(prefix: string, note: string): Promise<MacBlock>;
  removeMacBlock(prefix: string): Promise<void>;

  /** Says what the Wi-Fi of a VLAN at a site is called. A VLAN can have several. */
  /** Which Wi-Fi leads to which VLAN, by name, site and VLAN. */
  wifi(signal?: AbortSignal): Promise<WifiPlace[]>;
  addWifiName(siteId: string, vlan: number, name: string): Promise<WifiName>;
  removeWifiName(siteId: string, vlan: number, name: string): Promise<void>;

  /** By address space and address. */
  visitors(signal?: AbortSignal): Promise<VisitorNetwork[]>;
  /** Which devices would be deleted, if that were turned on. It changes nothing. */
  oldDevices(signal?: AbortSignal): Promise<OldDevices>;
  /** Whether old devices are deleted by themselves, and whether administrators can delete one. Only the owner can turn either on. */
  setDeletion(what: { byAge?: boolean; byHand?: boolean }): Promise<void>;
  /** Whether the server supports marking guest networks. */
  canMarkVisitors(signal?: AbortSignal): Promise<boolean>;
  /** What marking a network as being for visitors would do. Fails as marking it would. */
  checkVisitors(spaceId: string, cidr: string, signal?: AbortSignal): Promise<VisitorCheck>;
  /** The known are devices there that are no visitors. */
  markVisitors(spaceId: string, cidr: string, how: VisitorSettings, known: string[]): Promise<VisitorNetwork>;
  updateVisitors(id: string, how: VisitorSettings, revision?: string): Promise<VisitorNetwork>;
  unmarkVisitors(id: string): Promise<void>;

  /** By name, the revoked ones last. They come without their status. */
  eyes(signal?: AbortSignal): Promise<Eye[]>;
  eye(id: string, signal?: AbortSignal): Promise<Eye>;
  updateEye(id: string, eye: EyeSettings, revision?: string): Promise<Eye>;
  /** Shuts it out within seconds. A new token lets it back in. */
  revokeEye(id: string): Promise<void>;
  /** Collects right away, on one range or on all of them. Fails with Unavailable if it doesn't answer. */
  collectNow(eyeId: string, rangeId?: string): Promise<{ started: number; running: number }>;

  /** Those that can still be used. */
  tokens(signal?: AbortSignal): Promise<EnrollmentToken[]>;
  /** For a new eye at a site, or for new keys for an eye that's there already. */
  createToken(who: { siteId: string } | { eyeId: string }): Promise<CreatedToken>;
  revokeToken(id: string): Promise<void>;

  /** Whether pictures of cameras may be taken, for every device that nobody has decided about. */
  cameraPictures(signal?: AbortSignal): Promise<CameraPictures>;
  /** A no deletes the pictures. */
  allowCameraPictures(allowed: boolean): Promise<CameraPictures>;

  /** The revoked ones last. */
  workers(signal?: AbortSignal): Promise<Worker[]>;
  scansBySite(signal?: AbortSignal): Promise<SiteScans[]>;
  createWorker(worker: WorkerSettings): Promise<CreatedWorker>;
  /** Moves a worker to another host, or lets it back in. Its old keys work until this is used. */
  createWorkerToken(id: string): Promise<CreatedWorker>;
  updateWorker(id: string, worker: WorkerSettings, revision?: string): Promise<Worker>;
  /** Shuts it out within seconds. Its tokens stop working too. */
  revokeWorker(id: string): Promise<void>;

  /** The switches, routers and access points that are read over SNMP. */
  switches(signal?: AbortSignal): Promise<Switch[]>;
  createSwitch(settings: SwitchSettings, access: SnmpAccess): Promise<Switch>;
  /** Keeps the credentials without new ones. Another address or port needs them again. */
  updateSwitch(id: string, settings: SwitchSettings, access?: SnmpAccess, revision?: string): Promise<Switch>;
  /** What was learned from it stays, and goes stale. */
  deleteSwitch(id: string): Promise<void>;
  /** Those that aren't in use any more, the last one first. One that has become a part of another isn't here. */
  outOfService(signal?: AbortSignal): Promise<Switch[]>;
  /** Nobody reads it from then on. Its name and its address are free, and everything that's known of it stays. */
  takeOutOfService(id: string): Promise<Switch>;
  /** Without an eye, the one that read it before does so again. Fails with AlreadyExists if another has its name or address. */
  bringBack(id: string, eyeId: string): Promise<Switch>;
  /** What there is to compare of two switches by their pages in the inventory. Fails with FailedPrecondition if they can't be one, and says why. */
  compareSwitches(deviceId: string, otherDeviceId: string, signal?: AbortSignal): Promise<SwitchPair>;
  /** Makes one switch of two. The one in service goes on as it is, and has the history of both. */
  joinSwitches(deviceId: string, otherDeviceId: string): Promise<Decided>;
  /** Remembers that they're two, and gives the decision. */
  keepSwitchesApart(deviceId: string, otherDeviceId: string): Promise<string>;
  /** What people have decided about which switch it is, the newest first. */
  switchDecisions(deviceId: string, signal?: AbortSignal): Promise<Decision[]>;
  undoSwitchDecision(decision: string): Promise<void>;
  /** Has its eye take a short look, with the settings that are saved. Takes up to half a minute. */
  testSwitch(id: string, signal?: AbortSignal): Promise<SwitchTest>;
  readSwitchNow(id: string): Promise<{ started: number; running: number }>;
  /** Approves a new MAC address for a switch whose hardware changed (replaced switch, stack master, VRRP). */
  /** Approves a MAC address for SNMPv2c on an attached IPv4 network (adds to the approved set). */
  approveSwitchMac(id: string, mac: string): Promise<Switch>;
  /** Removes a MAC address from a switch's approved SNMPv2c set. */
  removeSwitchMac(id: string, mac: string): Promise<Switch>;
  /** Other hardware is in its place, where no eye can see its MAC address. Its login goes to whatever answers there from now on. */
  switchReplaced(id: string): Promise<Switch>;
  /** Devices that say they're a switch, router or access point, and that nobody reads. */
  suggestions(signal?: AbortSignal): Promise<{ open: SwitchSuggestion[]; dismissed: SwitchSuggestion[] }>;
  /** What several switches are read with, and those that could share one. */
  logins(signal?: AbortSignal): Promise<Logins>;
  createLogin(name: string, access: SnmpCredentials): Promise<Login>;
  /**
   * Changes it for every switch that takes it. Keeps the credentials without new ones. A passphrase that can be guessed has to be
   * accepted if new gear gets it by itself. Each switch is read with the one that worked last until it has taken the new one.
   */
  updateLogin(id: string, name: string, access?: SnmpCredentials, shortAccepted?: boolean, revision?: string): Promise<Login>;
  /** Fails with FailedPrecondition while a switch takes it. */
  deleteLogin(id: string): Promise<void>;
  /** Has switches with the same credentials share them, under a new name or with a login that has the same. Changes nothing about how they're read. */
  shareLogin(switchIds: string[], into: { name: string } | { loginId: string }): Promise<Login>;

  /** The logins for single devices. */
  singleLogins(signal?: AbortSignal): Promise<SingleLogin[]>;
  createSingleLogin(name: string, access: SnmpCredentials): Promise<SingleLogin>;
  /** New credentials go to every device that takes it, and each is read anew. SNMPv2c and v3 can't be exchanged while one does. */
  updateSingleLogin(id: string, name: string, access?: SnmpCredentials, revision?: string): Promise<SingleLogin>;
  /** Stops reading every device that takes it. */
  deleteSingleLogin(id: string): Promise<void>;
  /** How a device is read, or why it isn't any more. Neither is set if nobody has ever wanted it, or somebody has stopped it. */
  single(deviceId: string, signal?: AbortSignal): Promise<{ reading?: SingleReading; ended?: SingleEnding }>;
  /** Asks the device once. Takes up to half a minute, and saves nothing. */
  testSingle(target: SingleTarget): Promise<SingleTest>;
  /** Reads it from now on. What was read before starts over. */
  /** Returns what whoever has saved it should know about where the login goes. */
  saveSingle(target: SingleTarget): Promise<void>;
  /** Its readings go too, and so does why it ended. */
  stopSingle(deviceId: string): Promise<void>;
  /** Where switches, routers and access points are managed, as somebody has said. */
  managementNetworks(signal?: AbortSignal): Promise<ManagementNetwork[]>;
  /** Whether gear in such networks can be read here at all. Otherwise it's only listed, and nobody asks there sooner than once a day. */
  readsGear(signal?: AbortSignal): Promise<boolean>;
  /** revision is the one that the change was made from. Fails with Aborted if somebody has changed the network since. */
  updateManagementNetwork(id: string, settings: ManagementNetworkSettings, revision?: string): Promise<ManagementNetwork>;
  /** A login, and all networks that it's for. They're all added, or none is. */
  addNetworks(what: NewNetworks): Promise<ManagementNetwork[]>;
  /** Nothing new is read there from then on, until it's said again. What was set up by hand still is. */
  leaveNetworkAlone(id: string, alone: boolean): Promise<ManagementNetwork>;
  /** Leaves its logins, and the switches that are read. */
  deleteManagementNetwork(id: string): Promise<void>;
  /** What Panoptes knows of in such a network. It sends nothing there for that. */
  gear(managementNetworkId: string, signal?: AbortSignal): Promise<GearList>;
  /** The same for all networks at once, by their ID, with only what an overview needs of each device. */
  allGear(signal?: AbortSignal): Promise<Record<string, GearInShort>>;
  /**
   * The press, and every later choice: reads gear with its network's logins, or leaves it alone until somebody says otherwise.
   * From the first one on, what's new there is read by itself. What isn't as it was shown comes back as changed, and isn't
   * read. Fails with Aborted if the network was changed since. It also ends the pause of logins. With shortLogins, somebody has
   * to have accepted that they can be guessed. handOver has the handOverKeys of gear that was set by hand, and that the network
   * looks after from then on. Until its login has worked there, it's read as before.
   */
  readGear(managementNetworkId: string, revision: string, choices: GearChoice[], tryAgain: string[], shortAccepted: boolean, handOver: string[]): Promise<{ reading: number; changed: Gear[] }>;
  /**
   * The press for gear that has nothing better than SNMPv2c: each is read as long as it's the one that was shown. The others stay
   * out until somebody chooses them. One that can't be read is in notRead, and holds nobody up.
   */
  readGearOverV2c(managementNetworkId: string, revision: string, loginId: string, read: V2cChoice[], leave: V2cChoice[]): Promise<{ reading: number; notRead: NotRead[] }>;
  /** For everyone in the organization. */
  dismissSuggestion(id: string): Promise<void>;
  restoreSuggestion(id: string): Promise<void>;
}

// --- Networks ---

export interface Network {
  sites: Site[];
  /** Networks in which each IP address stands for one host. */
  spaces: (Named & { revision?: string })[];
  ranges: Range[];
  exclusions: Exclusion[];
  owned: OwnedNetwork[];
  /** The built-in ones first. */
  macBlocks: MacBlock[];
  /** The list for every site first, and then those of sites that have one of their own. */
  commonPorts: CommonPorts[];
  /** What to fill in for a new range of either kind. */
  defaults: { attached: RangeSettings; routed: RangeSettings };
}

export interface Ports {
  tcp: number[];
  udp: number[];
}

/** The open ports that are nothing special. */
export interface CommonPorts extends Ports {
  /** What it is right now, to send back with an update. */
  revision?: string;
  /** Not set for the list that counts wherever a site has none of its own. */
  site?: Named;
  /** Nobody has changed it. */
  builtIn: boolean;
}

export interface Site extends Named {
  /** What it is right now, to send back with an update. */
  revision?: string;
  /** The one that its networks are in, unless a range says otherwise. */
  space: Named;
}

export interface SiteSettings {
  name: string;
  /** Empty makes an address space of its own, with the site's name. */
  spaceId: string;
}

/** Trying all TCP ports of the devices, a seventh a day. */
export interface EveryPort {
  /** This version has it. If not, there's nothing to show. */
  available: boolean;
  enabled: boolean;
  /** Somebody has decided, either way. */
  answered: boolean;
  /** One for each address space with devices that would take part. */
  estimates: EveryPortEstimate[];
  ranges: EveryPortRange[];
  machines: LeftOut;
  printers: LeftOut;
  /** Those that stopped answering too often. */
  troubled: LeftOut;
  /** Those whose usual scans never get to the end. The others in their network have waited for that in vain. */
  unscanned: LeftOut;
  /** How many share a range with a machine or a medical device. */
  neighbors: number;
  /** Somebody has changed the trial's setting, and what sends the scans hasn't been restarted since. Until then, nobody can switch it on. */
  settingDiffers: boolean;
  /** The only devices that it's tried with for now, and how many IDs in the setting are no device's. Not set if it's for all. */
  trial?: LeftOut & { unknown: number; /** IDs that have to be in the setting, too, each with the device that waits for it. */ missing: Named[] };
  /** Set if it's on, and no device has had a part for more than a day. */
  standstill?: EveryPortStandstill;
}

/** Why no device gets a part. */
export interface EveryPortStandstill {
  /** When the last part ended, if there was one. */
  last?: Date;
  /** What keeps most of them from it, by the server's name for it. Empty: nothing does. */
  whyNot: string;
  /** The device that it's about, such as the one that the others wait for. */
  because?: Named;
  /** When the next usual scan is due that takes a part along. Not set if each device has one without a part first. */
  next?: Date;
}

export interface EveryPortEstimate {
  space: Named;
  devices: number;
  /** How long a round takes. 0 if there's no time for it at all, or a problem. */
  days: number;
  /** What keeps it from being 7. */
  limit?: "workers" | "routers";
  workers: number;
  workersNeeded: number;
  /** How many of them may be behind a router, as seen from a worker. */
  routed: number;
  /** Those that answer nobody but their eye. They aren't among the devices, and take months. */
  silent: number;
  /** Connections through routers, if all of those are behind one, and the most of all scans together. */
  perHour: number;
  mostPerHour: number;
  problem?: "no_worker" | "old_worker";
  /** It goes by scans that have ended here. */
  measured: boolean;
}

export interface EveryPortRange {
  id: string;
  cidr: string;
  space: Named;
  /** Somebody has left it out. */
  off: boolean;
  /** The machine because of which it's left out by itself. */
  because?: Named;
}

/** How many devices there are, and the first few of them. */
export interface LeftOut {
  total: number;
  first: Named[];
}

/** A network that an eye collects from. */
export interface Range {
  /** What it is right now, to send back with an update. */
  revision?: string;
  id: string;
  settings: RangeSettings;
  eye: Named;
  site: Named;
  space: Named;
  /** How long one sweep takes if nothing answers. 0 if it's never swept. */
  sweepSeconds: number;
  /** The last sweep that has arrived. */
  lastSweep?: Sweep;
  /** Whether workers connect to the devices there. */
  scans: PortScan;
  /** The eye can't collect there until the guard on its host has this. */
  guardLacks?: GuardChange;
}

/** What's known of a range before it's saved. */
export type RangeCheck = Pick<Range, "sweepSeconds" | "scans" | "guardLacks"> & { /** The network for visitors that it's in. */ visitorNetwork?: string };

export interface RangeOffers {
  /** By address. The server stops at a hundred. */
  offers: RangeOffer[];
  /** Networks that a router reaches the internet through, so they aren't offered. */
  provider: string[];
}

/** Why somebody should think about an offer first. Unknown is one that this app doesn't know. */
export type OfferDoubt = "provider" | "size" | "exclusion" | "same_network" | "host" | "too_much" | "unknown";

/** A network that a router is in. What it's called is the router's word, and can be anything. */
export interface RangeOffer {
  /** What adding it takes, with everything filled in. */
  settings: RangeSettings;
  router: Named;
  interface: string;
  alias: string;
  vlan?: number;
  vlanName: string;
  addresses: number;
  eye: Named;
  space: Named;
  /** Whether it's ticked to begin with. */
  chosen: boolean;
  doubts: OfferDoubt[];
  scans: PortScan;
  guardLacks?: GuardChange;
  /** When somebody said that nobody wants it. */
  dismissed?: Date;
}

export interface PortScan {
  /** Partly: the guard lets the worker into some of it. Unknown is one that this app doesn't know. */
  state: "scanned" | "off" | "no_worker" | "no_worker_at_site" | "worker_offline" | "waits_for_guard" | "guarded" | "partly" | "excluded" | "unknown";
  /** The one that this is about. */
  worker?: Named;
  /** What would let it in, if the guard is in the way. */
  change?: GuardChange;
}

/** Something that's missing in the configuration of the firewall guard on a host. */
export interface GuardChange {
  kind: "worker_vlan" | "worker_routed" | "eye_vlan" | "eye_management";
  /** Empty if it isn't known. It's what the host says about itself. */
  host: string;
  interface: string;
  network: string;
  /** The guard there has the command that does it. */
  canAllow: boolean;
  /** What the first network that a guard lets a worker into takes besides. Not set if it isn't the first. */
  addresses?: GuardAddresses;
}

/** Where a worker always has to get to: where it enrolls, and the message bus. */
export interface GuardAddresses {
  agent: string;
  nats: string[];
}

export interface Sweep {
  finished: Date;
  /** Why it didn't cover the whole range. Not set if it did. */
  problem?: string;
  /** When one last covered it all. */
  lastOk?: Date;
  /** Something answers for the whole range, such as a firewall. */
  blanketResponder: boolean;
}

/** What can be chosen about a range. Every "minutes" is between two runs, and 0 means never. */
export interface RangeSettings {
  eyeId: string;
  cidr: string;
  /** Empty means the eye's. */
  siteId: string;
  /** Empty means the site's for an attached range, and the eye's routed one for a routed range. */
  spaceId: string;
  reach: Attached | Routed;
  reverseDns: boolean;
  /** The DNS servers that know the names. Empty means the ones that the eye's host uses. */
  resolvers: string[];
  /** 0 means that only the eye's own limits count. */
  packetsPerSecond: number;
  /** Workers connect to the devices there, to find out what they run. */
  portScan: boolean;
}

/** On an interface of the eye's host, so everything there answers to ARP. */
export interface Attached {
  kind: "attached";
  interface: string;
  sweepMinutes: number;
  refreshMinutes: number;
  ipv6ProbeMinutes: number;
  neighborTableMinutes: number;
  /** The protocols to listen for, such as mdns. */
  listen: string[];
  askMinutes: number;
}

/** Behind a router, so it's swept with echo requests and connects. */
export interface Routed {
  kind: "routed";
  /** An address that always answers. A sweep only counts if it does. */
  anchor: string;
  sweepMinutes: number;
  tcpPorts: number[];
}

/** A network that nothing is ever sent to, whatever the ranges say. */
/** A network, as an eye hears it on one of its interfaces. */
export interface DhcpSegment {
  eye: Named;
  site: Named;
  interface: string;
  /** Empty if no range says what the network is. */
  cidrs: string[];
  /** Whoever is heard still counts as belonging there, and nobody is alerted. */
  learning: boolean;
  /** Those that belong there first. */
  servers: DhcpServer[];
  /** How many more nobody knows. */
  more: number;
  /** How often a new server was named after there was no more room for new ones. The same one can count more than once. */
  refused?: { times: number; last: Date };
}

export interface DhcpServer {
  /** An address, or a DUID in hexadecimal. It's what the server says it is. */
  server: string;
  allowed: boolean;
  /** Unset if it was never heard. */
  first?: Date;
  last?: Date;
}

export interface Exclusion {
  /** What it is right now, to send back with an update. */
  revision?: string;
  id: string;
  cidr: string;
  /** Not set if it's excluded in every address space. */
  space?: Named;
  reason: string;
}

export interface StoppedSwitches {
  /** By name. address is where it's read now, and excluded what the exclusion is about, which can be another one of its addresses. */
  stopped: { switch: Named; address: string; excluded: string }[];
  /** How many more there are than fit in. */
  more: number;
}

export interface ExclusionSettings {
  cidr: string;
  /** Empty means every address space. */
  spaceId: string;
  reason: string;
}

export interface OwnedNetwork {
  cidr: string;
  note: string;
}

/** Locally administered MAC addresses that nobody made up. */
export interface MacBlock {
  /** How they begin, or a whole address with a length in bits. */
  prefix: string;
  /** Who gives them out. */
  note: string;
  builtIn: boolean;
}

export interface VisitorSettings {
  /** In order. Empty if nobody has said which. */
  vlans: number[];
  /** Visitors there are scanned like other devices. */
  scan: boolean;
  /** Eyes ask there what devices are called. */
  askNames: boolean;
}

/** What would be deleted by itself, now, in a year and in three years. */
export interface OldDevices {
  byAge: boolean;
  byHand: boolean;
  keptDays: number;
  /** The same for devices that make up their MAC address. */
  randomizedDays: number;
  /** All that there are, with the hidden ones. */
  devices: number;
  forecasts: DeletionForecast[];
  /** When the first one can go, if none is seen until then. If it's off, that's as if it were turned on now. Without it, none can. */
  first?: Date;
  /** Looking at all of them took too long, so `first` or some of the forecasts are missing. */
  incomplete: boolean;
  /** How many are old enough, and stay because nobody is looking at their network now. */
  waiting: number;
  /** Since when days count, in UTC. */
  countedFrom?: Date;
  /** The last run, and how many it deleted. */
  ran?: { at: Date; deleted: number };
  /** How many have gone by themselves so far. */
  deleted: number;
  /** The most that go in one run. There's one each hour. */
  mostAtOnce: number;
  /** Eyes that aren't heard, with each site that they look at. Until they are, nothing goes there. */
  paused: { site: Named; eye: Named; since?: Date }[];
  /** Set if there's doubt about the server's date. Days are in UTC, such as 2026-12-24. */
  clock?: DoubtedClock;
}

export interface DoubtedClock {
  day: string;
  /** The last day without doubt. Without one, there was none yet. */
  trusted?: string;
  /** On how many more days Panoptes has to be running. */
  days: number;
  /** Days aren't enough: somebody has to say that the date is right. */
  person: boolean;
}

/** It goes by the devices that aren't here now, as if none of them came back. */
export interface DeletionForecast {
  at: Date;
  goes: number;
  /** Some of them, those first that nobody has seen for longest. */
  first: Named[];
  /** As old, and they stay: because people have done something with them, or because of an alert. */
  kept: number;
  alerted: number;
}

/** A network for visitors. The mark goes for everything in it. */
export interface VisitorNetwork extends VisitorSettings {
  /** What it is right now, to send back with an update. */
  revision?: string;
  id: string;
  space: Named;
  cidr: string;
  marked: Date;
  /** The devices that were there before have been gone through. Until then, the numbers are too low. */
  reviewed: boolean;
  /** Those with a range in it. */
  eyes: Named[];
  /** How many visitors have an address there now, and how many had one in the last seven days, by hardware address. */
  now: number;
  week: number;
  /** How many were seen for the first time while it was marked. Nobody was told of them. */
  cameSince: number;
}

export interface VisitorCheck {
  visitors: number;
  /** Those that have been elsewhere too, and stay as they are. */
  ordinary: number;
  vlans: number[];
  /** Devices there that may be no visitors, the most likely first. */
  residents: Resident[];
}

/** A device that has been there for over 30 days, or could be the network's gateway. */
export interface Resident {
  device: Named;
  ip: string;
  vendor: string;
  type: string;
  firstSeen: Date;
  perhapsGateway: boolean;
}

/** What the Wi-Fi of a VLAN is called, in the words of a person. */
export interface WifiName {
  site: Named;
  vlan: number;
  name: string;
}

/** A VLAN at a site that a Wi-Fi leads to. */
export interface WifiPlace extends WifiName {
  /** What the switches there call the VLAN. Empty if they don't. */
  vlanName: string;
  /** How many devices are in it now. */
  now: number;
  /** Sign-ins or access points say so. Otherwise, only a person has. */
  learned: boolean;
  /** How many access points have it, if no VLAN is known. Then the VLAN is 0. */
  points?: number;
}

// --- Eyes ---

/**
 * Waiting has enrolled, and hasn't been heard from yet. Degraded is running, with something
 * wrong. Offline hasn't been heard from for a while. Revoked has been shut out.
 */
export type EyeState = "waiting" | "online" | "degraded" | "offline" | "revoked";

export interface Eye extends Named {
  /** What it is right now, to send back with an update. */
  revision?: string;
  site: Named;
  /** The address space of its routed ranges. A host has one routing table, so there's only one. */
  routedSpace: Named;
  routedPacketsPerSecond: number;
  state: EyeState;
  /** What's wrong, one line each, the most important first. */
  problems: string[];
  lastHeard?: Date;
  enrolled?: Date;
  revoked?: Date;
  ranges: number;
  /** Empty if it's never been heard from. */
  version: string;
  started?: Date;
  /** How far its clock is ahead of the server's. Negative if it's behind. */
  clockAheadSeconds: number;
  /** Whether it goes by the newest settings. */
  upToDate: boolean;
  /** What it says about itself. Only set by eye(), once it has been heard from. */
  status?: EyeStatus;
  /** The machines that it has noticed to answer or speak for others. Only set by eye(). */
  speaksForOthers: SpeaksForOthers[];
  /** Nobody has let in the keys that it has now, so it gets no login. */
  unapproved?: boolean;
  /** How many switches, routers and access points it has the login of. */
  switchLogins?: number;
}

export interface EyeSettings {
  name: string;
  siteId: string;
  /** Can't change while the eye has routed ranges. */
  routedSpaceId: string;
  routedPacketsPerSecond: number;
}

export interface EyeStatus {
  /** The host's firewall. Unless its state is ok, the eye collects nothing. */
  guard: { state: string; problem: string; checked?: Date; vlanInterfaces: string[]; managementInterfaces: string[] };
  collectors: Collector[];
  /** What it has collected and not delivered yet. */
  backlog: { messages: number; bytes: number; maxBytes: number; oldest?: Date; dropped: number; problem: string };
  /** The host's connection tracking table. Not set if it can't tell. */
  conntrack?: { entries: number; max: number };
}

/** One way of collecting, on one range, interface or device. */
export interface Collector {
  /** Such as arp_sweep, or for a protocol that it listens for, mdns. */
  method: string;
  /** The range that it's about, whose name is the network. */
  range?: Named;
  device?: Named;
  interface: string;
  state: "ok" | "warning" | "error" | "disabled";
  message: string;
  since?: Date;
  lastFinished?: Date;
  running: boolean;
  intervalMinutes: number;
  /** The interface that the host reaches a routed range through. */
  egress: string;
}

export interface EnrollmentToken {
  id: string;
  /** Where a new eye will be, or where the one that's there already is. */
  site: Named;
  /** The eye that gets new keys with it. Not set if it's for a new one. */
  eye?: Named;
  created: Date;
  expires: Date;
}

export interface CreatedToken {
  token: EnrollmentToken;
  /** What to enroll with. The server can't show it again. */
  secret: string;
  /** The server to enroll at. Empty if the installation doesn't say where that is. */
  serverUrl: string;
}

// --- Workers ---

export type WorkerState = "not_enrolled" | "waiting" | "online" | "offline" | "revoked";

export interface WorkerSettings {
  name: string;
  /** Whose devices it connects to. Without any, it does nothing. */
  spaceIds: string[];
  /** The sites that it's only for. Without any, it's for all that isn't a site's own. Not set: they stay as they are. */
  siteIds?: string[];
}

export interface Worker extends Named {
  /** What it is right now, to send back with an update. */
  revision?: string;
  spaces: Named[];
  sites: Named[];
  /** Its version doesn't know about sites, so they don't count yet. */
  ignoresSites?: boolean;
  /** Why it scans nothing: its host is set to have the firewall guard limit it first, and that doesn't, in the worker's words. */
  waitsForGuard?: string;
  /** Nobody has chosen its sites. Panoptes did, because its firewall guard only lets it into networks there. */
  siteByItself?: boolean;
  /** They're still the ones that its guard lets it into networks at, as far as anybody can tell. */
  followsGuard?: boolean;
  /** The sites that it only gets into a part of. */
  partly?: { site: Named; reached: number; networks: number }[];
  state: WorkerState;
  lastHeard?: Date;
  /** When it got the keys that it has now. */
  enrolled?: Date;
  revoked?: Date;
  /** Empty if it's never been heard from. */
  version: string;
  /** How many devices it's connecting to right now. */
  scanning: number;
  /** Until when somebody can enroll with a token that wasn't used yet. */
  tokenExpires?: Date;
  /** Until when it's shut out, because it flooded the message bus, or logged in there under another name. */
  suspended?: Date;
  otherName?: boolean;
  /** What it finds gets lost, until it's upgraded. */
  tooOld?: boolean;
  /** Why its host's firewall guard doesn't hold it back, in the worker's words. Not set if it does, or if there's none. */
  unguarded?: string;
  /** Its host's firewall guard has the command that lets it in somewhere, and what the first network takes besides. */
  guardCanAllow?: boolean;
  guardAddresses?: GuardAddresses;
}

/** How far the scans have got at a site. A device counts where its own page says that it is. */
export interface SiteScans {
  /** Not set for devices of which nobody knows where they are. */
  site?: Named;
  devices: number;
  /** In the last 24 hours. */
  scanned: number;
  waiting: number;
  waitingSince?: Date;
  underway: number;
  /** The most first. */
  byWorker: { worker: Named; devices: number }[];
  /** Who scans there now. */
  inCharge: Named[];
  /** Those are only for this site, and maybe others. */
  own: boolean;
  /** When its own workers were last heard, if none of them is there. */
  ownSilentSince?: Date;
  /** A worker without sites is there, and could take over. */
  standIn: boolean;
  /** The address spaces where nobody scans the site's devices. */
  nobodyIn: Named[];
}

export interface CreatedWorker {
  worker: Worker;
  /** What to enroll with. The server can't show it again. */
  secret: string;
  /** Empty if the installation doesn't say where it is. */
  serverUrl: string;
  expires: Date;
}

// --- Switches ---

export interface SwitchSettings {
  name: string;
  address: string;
  /** 161, mostly. */
  port: number;
  /** Where the hosts are that are plugged into it. Empty means the eye's site. */
  siteId: string;
  /** Empty means the site's. */
  spaceId: string;
  /** The eye that reads it. Empty means that nobody does. */
  eyeId: string;
  /** Such as auto, standard or cisco-ios. */
  profile: string;
  vrfs: Vrf[];
  /** 0 leaves an interval to the eye. */
  topologyMinutes: number;
  fdbMinutes: number;
  neighborsMinutes: number;
  /**
   * Some versions of EXOS can crash when they're asked for neighbors over EDP, some of Cisco IOS for those over LLDP, and
   * some of NX-OS for the devices of each VLAN.
   * Empty: only the others are asked.
   */
  carefulNeighbors: "" | "anyway" | "never";
  /** Ports that Panoptes gets wrong. */
  ports: PortRole[];
}

/** Another routing table of a router. */
export interface Vrf {
  name: string;
  spaceId: string;
  /** What the router calls its SNMP context, if that isn't the VRF's name. */
  context: string;
}

export interface PortRole {
  name: string;
  /** Hosts are plugged in at an edge port. Behind an uplink, there's another switch. */
  treatAs: "edge" | "uplink";
}

/** What a switch is read with: credentials of its own, or a login that others take too. */
export type SnmpAccess = SnmpCredentials | { version: "login"; id: string };

/** Credentials, which are only ever sent to the server. */
export type SnmpCredentials =
  | { version: "v3"; user: string; auth: string; authPassphrase: string; priv: string; privPassphrase: string }
  /** Some routers have a community string for each VRF. */
  | { version: "v2c"; community: string; byVrf: Record<string, string> };

export type SwitchState = "off" | "waiting" | "ok" | "warning" | "error" | "excluded";

export interface Switch {
  id: string;
  /** Panoptes has found it itself. Somebody has set up all others. */
  found?: boolean;
  settings: SwitchSettings;
  site: Named;
  space: Named;
  poller?: Named;
  /** Its page in the inventory. Empty until it has been read. */
  deviceId: string;
  /** What may be shown of the credentials. */
  access?: ShownAccess & {
    /** Not set if the credentials are its own. */
    login?: Named;
  };
  /** What isn't wrong, and could be better. */
  warnings: string[];
  state: SwitchState;
  message: string;
  /** It isn't read as it should be, and that doesn't end by itself. */
  needsPerson?: boolean;
  collectors: Collector[];
  /** It has answered over SNMPv3, so it needn't be read over SNMPv2c. */
  answeredV3: boolean;
  /** The MAC addresses approved for SNMPv2c on an attached IPv4 network. */
  approvedMacs: string[];
  /** The MAC address currently holding the switch's IPv4 address, if uncontested. */
  currentMac?: string;
  /** True when the MAC address is why the switch isn't read right now. */
  macMismatch: boolean;
  multipleAnswers?: boolean;
  /** It isn't read because another device answers at its address, and its eye can't see whether it's the same one. */
  maybeReplaced: boolean;
  /** When somebody added it. */
  added: Date;
  /** Since when nobody reads it because it isn't at its address. It goes on by itself once it's found, so there's no eye to choose. */
  displaced?: Date;
  /** Since when it's out of service. */
  outSince?: Date;
  revision?: string;
  retiredAfterDays?: number;
  /** The entry of the other hardware that has its address now, if it went out of service because of that. */
  replacedBy?: Named;
  /** Other hardware may be at its address, and this is when that's decided. Once it's over, the next reading does. */
  decides?: Date;
}

/** Two switches side by side, in the order that they were asked for. */
export interface SwitchPair {
  one: SwitchOutline;
  other: SwitchOutline;
  /** What the one page in the inventory would be called. */
  name: string;
  /** They've been seen at the same time, which one switch hardly is. */
  atOnce: boolean;
}

export interface SwitchOutline {
  deviceId: string;
  macs: { mac: string; vendor: string }[];
  firstSeen?: Date;
  lastSeen?: Date;
}

export interface ShownAccess {
  version: string;
  user: string;
  auth: string;
  priv: string;
  /** What a device is read with while it changes from SNMPv2c to version, or the other way round. */
  inUse?: string;
}

export interface Login extends Named {
  access: ShownAccess;
  warnings: string[];
  /** Who takes it. */
  switches: LoginSwitch[];
  revision?: string;
}

/** What Panoptes reads of a single device decides what it asks for, and how often. */
export type SingleKind = "printer" | "ups" | "storage";

/** A login for printers, battery backups and storage boxes. Switches never take one, and these never take a switch's. */
export interface SingleLogin extends Named {
  /** What it is right now, to send back with an update. */
  revision?: string;
  access: ShownAccess;
  /** Who's read with it, by address. Their names can be text from the device. */
  devices: SingleLoginDevice[];
}

export interface SingleLoginDevice extends Named {
  /** It isn't asked since a backup was restored. A new login has it asked again. */
  restored?: boolean;
  address: string;
  /** It said no, so nobody asks it any more. */
  refused: boolean;
}

/** Where a login goes, and what for. */
export interface SingleTarget {
  deviceId: string;
  kind: SingleKind;
  spaceId: string;
  address: string;
  port: number;
  eyeId: string;
  loginId: string;
}

/** How a device is read, as an administrator has said. */
export interface SingleReading {
  kind: SingleKind;
  space: Named;
  address: string;
  port: number;
  eye: Named;
  login: Named;
  /** The device said no to the login. Nobody asks it again before somebody corrects that. */
  refused: boolean;
  /** Why the login is kept back now. Empty if it isn't. */
  waits: string;
  /** What helps about that. */
  waitsHelp: string;
  /** Why its eye has stopped reading it. Empty if it hasn't. */
  stopped: string;
  /** Since when nobody has heard from its eye. What that said last is from before. */
  eyeOffline?: Date;
  /** Since when it has said no each time. Until that has gone on for an hour, it's still asked. */
  refusedSince?: Date;
  /** What the eye said about that. */
  refusedWhy: string;
  /** Since when something with another SNMPv3 identity answers there. That gets no login. */
  otherSince?: Date;
  since: Date;
}

/** Why it isn't read any more, although nobody has stopped that. */
export type SingleEnd = "address_taken" | "other_mac" | "contested" | "eye" | "switch" | "changed" | "other_device" | "login";

export interface SingleEnding {
  kind: SingleKind;
  /** Where it was read. */
  address: string;
  /** A newer server can have a reason that this app doesn't know. */
  why: SingleEnd | "";
  at: Date;
}

/** Why a test didn't work: refused, no answer, no way there, somebody else at that address, or anything else. */
export type SingleProblem = "auth" | "timeout" | "no_route" | "other_device" | "error";

export type SingleTest = { problem: SingleProblem; message: string } | { problem?: undefined; readings: DeviceReading[] };

export interface LoginSwitch extends Named {
  address: string;
  /** Not set if nobody reads it. */
  eye?: Named;
  /** The range that its address is in. Empty if there's none. */
  network: string;
  /** Nobody reads it then, so it neither takes a new login nor waits for one. */
  outOfService?: boolean;
  /** Set while it hasn't taken the login as it is now. why ends without a period. */
  waiting?: { why: string; help: string; readWithOld: boolean; oldStopped: boolean; tried?: Date };
}

export interface ManagementNetworkSettings {
  cidr: string;
  /** Empty means the site's. */
  spaceId: string;
  /** Empty means the first eye's. */
  siteId: string;
  /** In the order in which they're tried. */
  loginIds: string[];
  eyeIds: string[];
  /** Its first community string goes by itself to the network gear that's found there. Otherwise, each device takes a press. */
  sendsV2c?: boolean;
}

export interface ManagementNetwork {
  id: string;
  settings: ManagementNetworkSettings;
  space: Named;
  site: Named;
  logins: Named[];
  eyes: Named[];
  /** The gear set up by hand that it's there for. Without any, somebody has added it. */
  because: Named[];
  /** Since when gear is looked for there. */
  since?: Date;
  goesOn?: boolean;
  /** Its community string goes to new gear by itself whenever it goes on. settings.sendsV2c is whether that's so right now. */
  sendsV2c?: boolean;
  /** What a restored backup has for it isn't its own any more, so nothing new is read there. */
  outdated?: "login" | "eye";
  leftAloneAt?: Date;
  revision?: string;
}

export interface NewNetworks {
  login: { id: string } | { name: string; access: SnmpCredentials };
  networks: { cidr: string; spaceId: string }[];
}

/**
 * read, away for out of service, waits for somebody to choose it, alone if no login may go there now, trying for the first
 * time, refused the login, unreachable, unclear whether it's one that's known already, left out by somebody, and known: an
 * access point that doesn't answer, as is usual with a controller.
 */
export type GearState = "read" | "away" | "waits" | "alone" | "trying" | "refused" | "unreachable" | "unclear" | "left" | "known";

/** What says that it's gear. Those of makers and of a person are weak: that maker has other things too, and a person's word isn't
 * the device's. in_network says nothing: it's only there, and gear with nothing but SNMPv2c is silent until it's asked. */
export type GearMark = "lldp" | "cdp" | "edp" | "classified" | "chosen" | "mac_maker" | "engine_maker" | "in_network";

export interface Gear {
  /** For choosing it, as it was shown. Empty if there's nothing to choose. */
  key: string;
  /** The lowest first. There's at least one. */
  addresses: string[];
  name: string;
  /** Such as switch or access point. Empty if nobody has said. */
  kind: string;
  /** Empty if nobody knows. */
  maker: string;
  mac: string;
  /** Its page in the inventory. */
  deviceId: string;
  /** Since when it's known here. */
  firstSeen?: Date;
  /** What it's read as, or was. */
  record?: Named;
  state: GearState;
  scheduled?: boolean;
  /** It doesn't get any further without a person. */
  needsPerson?: boolean;
  /** It was tried in vain too often, and isn't again by itself. */
  gaveUp?: boolean;
  readingProblem?: string;
  /** It's read, and readingProblem says what's missing. */
  partly?: boolean;
  /** Why it isn't read, in words without a period at the end. */
  why: string;
  /** What somebody can do about it, likewise. */
  help: string;
  marks: GearMark[];
  /** Not set for what's read or out of service. */
  group?: "sure" | "maybe" | "not_now";
  /** Whether it's ticked to begin with. */
  ticked: boolean;
  /** The last try, and the next one if it's tried again by itself. */
  triedBy?: Named;
  triedAddress?: string;
  triedAt?: Date;
  nextTry?: Date;
  /** For unclear ones: which device it may be. */
  looksLike?: Named;
  /** Somebody has made it one device with looksLike, which answers at its own address too. */
  bothAnswer: boolean;
  /** How it could be read over SNMPv2c. Not set if that's no question. */
  v2c?: GearV2c;
  /** For one that's read as somebody has set it by hand: for giving it to the network's care. Empty if that's no question. */
  handOverKey: string;
  /** Why that can't be, without a period at the end. */
  handOverProblem: string;
}

export interface GearV2c {
  /** Whom a press is for. Without a MAC address, it's for whoever has the address. */
  address: string;
  mac: string;
  /** The logins of its network for SNMPv2c. */
  logins: Named[];
  eye?: Named;
  /** There's a router between them, so the eye can't check who's there. */
  routed: boolean;
  /** Nobody sees which MAC address it has. */
  forAddress: boolean;
  /** It has answered the first question of SNMPv3. Nobody has signed that. */
  answersV3: boolean;
  /** Why it can't be read that way, and what helps, without a period at the end. Empty if it can. */
  cannot: string;
  help: string;
}

/** Exactly as it was shown. */
export type V2cChoice = Pick<GearV2c, "address" | "mac" | "routed"> & { eyeId: string };

export interface NotRead {
  address: string;
  why: string;
  help: string;
}

/** A key only says that there's something to choose. */
export interface GearInShort {
  all: Gear[];
  more: number;
  /** One of the network's logins is paused. */
  isPaused: boolean;
}

export interface GearList {
  all: Gear[];
  /** How many more there are than fit in. */
  more: number;
  /** Whether it can be read here. If not, cannotRead says why, without a period at the end. */
  canRead: boolean;
  cannotRead: string;
  /** Panoptes has made the network because of gear set up by hand, and nothing like that is read there now. cannotRead says so. */
  stopped?: boolean;
  /** Changes with the network. */
  revision: string;
  /** What goes on by itself. Without since, nobody has pressed yet. */
  goesOn: { since?: Date; logins: Named[]; eyes: Named[] };
  /** Logins that too many devices have turned down lately. */
  paused: { login: Named; until: Date; refusedBy: number }[];
  /** Logins of goesOn whose passphrases are short enough to be guessed. */
  shortLogins: Named[];
  /** What's in the way of seeing gear there at all, without a period at the end. Empty if there's nothing. */
  seesLittle: string;
}

export interface GearChoice {
  key: string;
  /** If not, it's left alone until somebody chooses otherwise. */
  read: boolean;
}

export interface Logins {
  all: Login[];
  /** Switches that have the same credentials, each its own copy. */
  same: { switches: LoginSwitch[]; access: ShownAccess; login?: Named }[];
}

export interface SwitchTest {
  /** Not set if it can be read. Then there's the rest. */
  problem?: string;
  name: string;
  description: string;
  profile: string;
  checks: SwitchCheck[];
}

export interface SwitchCheck {
  method: string;
  /** Empty for the global routing table. */
  vrf: string;
  state: "ok" | "empty" | "missing" | "failed" | "skipped";
  message: string;
}

/** All of the text is what the device says about itself. */
export interface SwitchSuggestion {
  id: string;
  name: string;
  description: string;
  capabilities: string[];
  mac: string;
  addresses: string[];
  /** What to start with. The credentials are missing, and perhaps the address. */
  settings: SwitchSettings;
  heard: { by: Named; port: string; protocol: string }[];
  lastSeen: Date;
}

// --- Access ---

export interface User {
  /** What their role is right now, to send back with another one. */
  revision?: string;
  id: string;
  username: string;
  role: Role;
  created: Date;
  /** Not set if they never have. */
  lastSignedIn?: Date;
  disabled: boolean;
  /** Only a command on the server makes somebody else the owner. */
  owner: boolean;
  /** How they sign in, if it isn't with a password. */
  link?: Link;
  /** They're disabled because their directory has shut them out, and not by an administrator. */
  shutOut?: boolean;
  /** How many of the keys and tokens that they've made pause. */
  paused?: number;
  /** It's the directory's groups that decide about their role, and no administrator. */
  roleByGroup?: boolean;
  /** They come from a directory where groups give roles, so that theirs can be left to those. */
  groupsThere?: boolean;
  /** How many of the keys and tokens that they've made pause until they're an administrator again. */
  takeAdmin?: number;
}

export interface WaitingPerson {
  id: string;
  identity: Identity;
  /** What they'd be called here. It has a number if somebody has or had that name. */
  username: string;
  firstSeen: Date;
  lastSeen: Date;
}

/** Something that a user made, and that whoever has it can still use. It belongs to the installation. */
export interface UserAccess {
  id: string;
  kind: "key" | "eye_token" | "worker_token" | "other";
  /** The key's own name, or what the token is for: the eye, the worker, or the site of a new eye. */
  name: string;
  created: Date;
  /** Only for a key. Good to a few minutes, and not set if it never was. */
  lastUsed?: Date;
  /** Only for a token. */
  expires?: Date;
  /** It doesn't work for now, because the directory hasn't said that whoever made it is still there. */
  paused?: boolean;
  /** It only goes on once whoever made it is an administrator again. */
  takesAdmin?: boolean;
}

export interface ChangeFilter {
  /** The ID of who did it. */
  user?: string;
  /** The first part of an action, such as site. */
  kind?: string;
  /** Such as site.created. */
  action?: string;
  /** The ID of what it was done to. It takes the kind too. */
  object?: string;
  from?: Date;
  until?: Date;
}

export interface ChangePage {
  entries: ChangeEntry[];
  /** Asks for older ones. Not set if there are none. */
  next?: string;
  /** Every action that there is, in the order to show them. */
  actions: string[];
}

export interface ChangeEntry {
  id: string;
  at: Date;
  /** A user, a command on the server, or somebody who couldn't sign in. */
  by: "user" | "host" | "nobody";
  /** Under the name that they have now. */
  user?: Named;
  /** The address that it came from, or a network if it's IPv6. Empty for the server itself. */
  from: string;
  /** Such as site.created. It can be one that this app doesn't know. */
  action: string;
  /** What it was done to, under its name at that time. It can be gone, so nothing links to it. Either can be empty. */
  objectId: string;
  objectName: string;
  details: ChangeDetail[];
  /** It was a change to several devices, and those can still be as they were before. */
  canUndo?: boolean;
}

/** One thing that's different. "different" is for what the log doesn't say, because it's long, or has a secret in it. */
export type ChangeDetail = { name: string } & (
  | { kind: "is"; value: string }
  | { kind: "became"; before: string; after: string }
  | { kind: "count"; added: number; removed: number }
  | { kind: "different" }
);

export interface NewUser {
  username: string;
  password: string;
  role: Role;
}

/** What a program shows to ask the lookup API who has an address. */
export interface LookupKey {
  id: string;
  name: string;
  /** Where it can look. The first one is where it looks if a request doesn't say. */
  spaces: Named[];
  /** How many addresses it can look up in a minute. */
  perMinute: number;
  /** What it gets to see on top of who has an address. */
  extras: KeyExtra[];
  created: Date;
  /** Good to a few minutes. Not set if it never was. */
  lastUsed?: Date;
  revoked?: Date;
  /** It doesn't work for now: the directory has shut out whoever made it, or wasn't asked yet since a restore. */
  paused?: boolean;
}

export interface NewLookupKey {
  name: string;
  /** The IDs of the address spaces, the default one first. */
  spaces: string[];
  perMinute: number;
  extras: KeyExtra[];
}

export type KeyExtra = "services" | "vulnerabilities";

/** What a script shows to search and export. */
export interface ScriptKey {
  id: string;
  name: string;
  /** Whether it gets to see those. */
  vulnerabilities: boolean;
  notes: boolean;
  created: Date;
  /** Good to a few minutes. Not set if it never was. */
  lastUsed?: Date;
  /** The address it was last used from, or the reverse proxy's. */
  lastFrom?: string;
  revoked?: Date;
  /** When it stops working, if somebody has set that. */
  expires?: Date;
  /** When it falls asleep if nothing uses it until then. If that's over, it's asleep. */
  sleeps: Date;
  /** As in LookupKey. */
  paused?: boolean;
}

export type NewScriptKey = Pick<ScriptKey, "name" | "vulnerabilities" | "notes" | "expires">;

export interface CreatedScriptKey {
  key: ScriptKey;
  /** What the script sends. The server can't show it again. */
  secret: string;
}

export interface CreatedKey {
  key: LookupKey;
  /** What the program sends. The server can't show it again. */
  secret: string;
}

export interface CameraPictures {
  allowed: boolean;
  /** This installation takes none. */
  unavailable: boolean;
  /** Who said so last. */
  by?: Named;
  at?: Date;
}
