import { timestampDate } from "@bufbuild/protobuf/wkt";
import type { UnwatchedRanges } from "../../../gen/panoptes/api/v1/occupancy_pb";
import { NotWatched_Reason as Reason, type NotWatched as ApiNotWatched } from "../../../gen/panoptes/api/v1/search_pb";
import type { Named } from "./types";

/** Why an eye that's running can't look somewhere. */
export type WhyNot = "router" | "silent" | "fewer" | "no_route" | "interface" | "guard" | "not_allowed" | "time" | "turned_off";

const reasons: Partial<Record<Reason, WhyNot>> = {
  [Reason.ROUTER]: "router",
  [Reason.SILENT]: "silent",
  [Reason.FEWER]: "fewer",
  [Reason.NO_ROUTE]: "no_route",
  [Reason.INTERFACE]: "interface",
  [Reason.GUARD]: "guard",
  [Reason.NOT_ALLOWED]: "not_allowed",
  [Reason.TIME]: "time",
  [Reason.TURNED_OFF]: "turned_off",
};

/** Somebody who should be looking: an eye, or a switch that an eye reads. */
export interface Watcher {
  who: Named;
  offline: boolean;
  /** Why it can't look there, if it isn't offline and anybody knows. */
  why?: WhyNot;
  /** What doesn't answer it: the router of the network, or an address that somebody has entered. */
  address?: string;
}

/** Nobody is looking at something any more, so nobody would notice if it changed. */
export interface NotWatched {
  /** The last moment in which somebody was. Not set if nobody ever has. */
  since?: Date;
  /** All who should be looking. One that isn't offline can't look there. */
  watchers: Watcher[];
}

/** Ranges that the same eyes don't look at for the same reason. */
export interface Unwatched {
  /** How many there are. The list can be shorter. */
  count: number;
  /** Since when the first of them isn't looked at. */
  since?: Date;
  ranges: { id: string; cidr: string; site: Named; notWatched: NotWatched }[];
}

export interface OfflineEye {
  eye: Named;
  site: Named;
  since: Date;
}

export const notWatched = (from?: ApiNotWatched): NotWatched | undefined =>
  from && {
    since: from.since && timestampDate(from.since),
    watchers: from.watchers.map(({ who, offline, reason, address }) => ({ who: { id: who?.id ?? "", name: who?.name ?? "" }, offline, why: reasons[reason], address: address || undefined })),
  };

export const unwatched = ({ count, since, ranges }: UnwatchedRanges): Unwatched => ({
  count,
  since: since && timestampDate(since),
  ranges: ranges.map(({ rangeId: id, cidr, site, notWatched: missed }) => ({ id, cidr, site: { id: site?.id ?? "", name: site?.name ?? "" }, notWatched: notWatched(missed) ?? { watchers: [] } })),
});
