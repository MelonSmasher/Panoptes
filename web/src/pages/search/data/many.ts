import type { Ownership } from "../../../api/whose";
import type { Named } from "./types";

/** What can be done to many devices at once. */
export type ManyChange = { addTag: string } | { removeTag: string } | { known: boolean } | { whose: Ownership };

/** Why nothing was done to a device. */
export type WhyAlone = "hidden" | "gone" | "merged" | "changed" | "again" | "full" | "other";

export interface LeftAlone {
  /** All of them. The list has the first few. */
  total: number;
  devices: { device: Named; why: WhyAlone }[];
}

export interface ManyDone {
  /** For taking it back. Empty if nothing was different before. */
  batch: string;
  changed: number;
  /** They were like that already. */
  unchanged: number;
  left: LeftAlone;
}

export interface ManyUndone {
  changed: number;
  left: LeftAlone;
}

export interface ManyApi {
  /** The IDs of everything that a query finds. Fails with FailedPrecondition if that's more than mostAtOnce. */
  found(query: string): Promise<string[]>;
  /** Changes all of them or, if that fails, none. */
  changeMany(ids: string[], change: ManyChange): Promise<ManyDone>;
  /** Takes back what a change did, apart from what somebody has changed since. */
  undoMany(batch: string): Promise<ManyUndone>;
}

/** How many devices can be changed at once. */
export const mostAtOnce = 1000;
