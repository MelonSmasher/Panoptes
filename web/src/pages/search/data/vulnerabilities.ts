// What the pages need to know about vulnerabilities. They all come from versions: nobody has
// tested any.

import type { Named } from "./types";

export interface VulnerabilityApi {
  /** What to update in the whole organization, the worst first. */
  updates(signal?: AbortSignal): Promise<NetworkUpdate[]>;
  /** The devices that need one of these: the first 20, or up to 1,000. */
  updateDevices(id: string, all: boolean, signal?: AbortSignal): Promise<UpdateDevices>;
  /** How old the data is, and what goes with it wherever it's shown. */
  vulnerabilityData(signal?: AbortSignal): Promise<VulnerabilityData>;
  /** The device's, the worst first. */
  vulnerabilities(deviceId: string, signal?: AbortSignal): Promise<DeviceVulnerabilities>;
  /** Software of the device that vulnerabilities name, while nobody can tell whether it has them. They count nowhere. */
  vulnerabilitiesByName(deviceId: string, signal?: AbortSignal): Promise<SoftwareByName[]>;
  /** Keeps one out of searches, counts and alerts. */
  suppress(suppression: NewSuppression): Promise<void>;
  unsuppress(id: string): Promise<void>;
}

export interface VulnerabilityData {
  supportEnded?: number;
  supportEnding?: number;
  supportPaid?: number;
  /** The NVD, CISA's catalog and the EPSS scores. */
  sources: DataSource[];
  /** How many are known to be exploited, but nobody has said yet which software has them. */
  exploitedWithoutSoftware: number;
  attributions: string[];
}

export interface DataSource {
  name: string;
  /** Not set if there's no data yet. */
  asOf?: Date;
  /** What went wrong the last time that somebody asked. The data is as it was before. */
  problem?: string;
  /** The source probably has something newer. */
  old?: boolean;
  /** The source has had nothing new for a month. */
  quiet?: boolean;
  /** How many of its records can't be read. Not set if all of them can. */
  unread?: number;
}

export interface DeviceVulnerabilities {
  found: Vulnerability[];
  /** Those that count now, also for what the device hasn't got at the moment. */
  suppressions: Suppression[];
  /** Every port with a likely one that's being exploited. Not set if the matches have all of them. */
  exploitedPorts?: number[];
  /** What to update, the worst first. Not set if the server doesn't say. */
  updates?: Update[];
}

/** Which version of some software has none of the vulnerabilities that are likely now. */
export interface Update {
  product: string;
  version: string;
  /** The lowest one that has nothing likely. Not set if none is known. */
  atLeast?: string;
  /** The distribution's package that atLeast is a version of. Without atLeast, nobody can tell which version is there. */
  from?: { name: string; distribution: string };
  /** It comes with the device's firmware, so nobody can update it by itself. "maybe" is for storage, where people can have installed it. */
  firmware?: "yes" | "maybe";
  /** That one still has some itself, so it has to be one after it. */
  later: boolean;
  /** How many likely ones it has now, or 0 if it's only here for oldestCounted, how many of them are known to be exploited, and how many are critical. */
  vulnerabilities: number;
  exploited: number;
  critical: number;
  /** How many of them no version ends. */
  unrepaired: number;
  ports: number[];
  /** The oldest version that the maker still looks at, if this one is older. */
  oldestCounted?: string;
}

/** One thing that somebody updates, on all of the devices where they'd do the same. */
export interface NetworkUpdate {
  id: string;
  kind: "software" | "package" | "system" | "firmware" | "storage";
  /** The software, the package or the system. Empty for a firmware. */
  name: string;
  /** The version that repairs it. Not set if there's none, and for a package and a firmware. */
  atLeast?: string;
  later: boolean;
  /** Whose package it is. */
  distribution?: string;
  /** Why there's no version of the package: the distribution hasn't repaired any of it yet, or doesn't repair this release any more. */
  without?: "not yet" | "no more";
  /** Whose firmware it is, and of what kind of device, by the filter for types. */
  maker?: string;
  type?: string;
  devices: number;
  /** How many of them are only probably by that maker. */
  probably: number;
  /** How many different ones the version ends. Without a version, nothing is promised, and then they're those that are there. */
  vulnerabilities: number;
  critical: number;
  high: number;
  exploited: number;
  /** How many stay open on one of the devices at least. */
  open: number;
  openExploited: number;
  /** When the first of them was seen on one of these devices. */
  since?: Date;
  parts: UpdatePart[];
}

/** Some software that's there now. included says that it comes with the system that the update is for. */
export interface UpdatePart {
  product: string;
  version: string;
  devices: number;
  /** The version of the distribution's package that repairs it. */
  atLeast?: string;
  included: boolean;
}

/** Some of the devices that need an update, or all of them. */
export interface UpdateDevices {
  total: number;
  devices: { id: string; name: string; ip: string; lastKnownIp?: string; parts: UpdatePart[] }[];
}

export interface SoftwareByName {
  product: string;
  /** Not set if the service doesn't say it. Then these are the ones of the last 90 days, and otherwise those that can't be compared. */
  version?: string;
  /** None if it's what the device runs itself. */
  ports: number[];
  /** How many there are, and how many of them are known to be exploited. */
  total: number;
  exploited: number;
  /** The worst ones first, and not all of them if there are more than 100. */
  vulnerabilities: VulnerabilityByName[];
}

export interface VulnerabilityByName extends Pick<Vulnerability, "id" | "severity" | "score" | "epss" | "exploited" | "description" | "published"> {
  /** What the vendor writes about the versions. */
  says?: string;
  /** Those of the software's ports where nobody has suppressed it. */
  openPorts: number[];
}

export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

export interface Vulnerability {
  /** Its CVE ID. */
  id: string;
  severity: Severity;
  /** How bad it would be, from 0 to 10. Not set if nobody has said. */
  score?: number;
  /** What somebody needs to use it, as a sentence. Not set if they need nothing, or if nobody has said. */
  needs?: string;
  /** How likely it is to be exploited in the next 30 days, from 0 to 1. */
  epss?: number;
  /** Set if it's known to be exploited. */
  exploited?: { since: string; action: string; ransomware: boolean };
  /** Somebody else's words. */
  description: string;
  published?: Date;
  /** Those that matter most, if there are many. */
  matches: VulnerableService[];
  /** How many other matches there are, and how many of those are likely and not suppressed. Not set: none. */
  more?: { matches: number; likely: number };
  /** Every port where nobody has suppressed it. Not set if the matches have all of them. */
  openPorts?: number[];
}

/** Why a service is thought to have a vulnerability. */
export interface VulnerableService {
  ip: string;
  port: number;
  transport: string;
  product: string;
  version: string;
  /** The version is one that has it. Otherwise, the caveats say what isn't known. */
  likely: boolean;
  caveats: string[];
  /** It only matters on some systems, and nobody knows whether this is one. */
  platformUnknown: boolean;
  /** Which versions have it, in words, as the NVD has it and as the vendor does. They may not agree. */
  nvdVersions: string[];
  vendorVersions: string[];
  /** What the service said. */
  evidence: string;
  /** It's what the device runs itself, and no service. This says how that's known: snmp, units, neighbor and so on. */
  system?: string;
  /** The notice of the software's maker that this goes by, and the versions that it names. */
  notice?: { by: string; url: string; versions: string };
  /** The suppression that covers it. */
  suppressedBy?: string;
}

export type SuppressionReason = "accepted" | "false_positive";

export interface NewSuppression {
  deviceId: string;
  vulnerability: string;
  /** Not set: every port. */
  port?: number;
  reason: SuppressionReason;
  note: string;
  /** Not set: never. */
  expires?: Date;
}

export interface Suppression extends Omit<NewSuppression, "deviceId"> {
  id: string;
  by: Named;
  since: Date;
}
