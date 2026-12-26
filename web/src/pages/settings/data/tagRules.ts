import type { Named } from "./types";

/** What devices get a tag by themselves. */
export interface TagRuleSettings {
  tag: string;
  /** Everything that it finds has the tag. */
  query: string;
  enabled: boolean;
}

export interface TagRule {
  /** What it is right now, to send back with an update. */
  revision?: string;
  id: string;
  settings: TagRuleSettings;
  /** How many have the tag because of this rule, and how many never get it. */
  devices: number;
  exceptions: number;
  /** When the search last ran. Not set before the first time. */
  checked?: Date;
  /** Why it doesn't work. Empty if it does. */
  problem: string;
  /** It was changed, and not every device has or has lost the tag yet. */
  underway: boolean;
}

/** Some devices: how many, and the first few. */
export interface Some {
  total: number;
  devices: Named[];
}

export interface TagRulePreview {
  /** How many the search finds. */
  finds: number;
  gain: Some;
  /** Those that lose the tag that the rule gives now. */
  lose: Some;
  /** The keys for scripts that can't search for the tag any more: those that may not see something, or all of them. */
  shutOut: ("vulnerabilities" | "notes" | "all")[];
}

export interface TagRuleDevices {
  total: number;
  devices: { device: Named; since: Date }[];
}

export interface TagRuleApi {
  tagRules(signal?: AbortSignal): Promise<TagRule[]>;
  /** 50 at a time: those that have the tag because of a rule, or those that never get it. */
  tagRuleDevices(id: string, exceptions: boolean, page: number, signal?: AbortSignal): Promise<TagRuleDevices>;
  /** What would change right now. Without an ID it's a new rule, and without settings it would be deleted. */
  previewTagRule(id: string | undefined, settings: TagRuleSettings | undefined, signal?: AbortSignal): Promise<TagRulePreview>;
  createTagRule(settings: TagRuleSettings): Promise<void>;
  updateTagRule(id: string, settings: TagRuleSettings, revision?: string): Promise<void>;
  deleteTagRule(id: string): Promise<void>;
  /** Says that a device never gets a rule's tag, or that it can again. */
  declineTag(id: string, deviceId: string, declined: boolean): Promise<void>;
}

export const tagRulePage = 50;
