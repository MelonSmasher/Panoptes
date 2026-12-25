import { timestampDate } from "@bufbuild/protobuf/wkt";
import type { NotWatched as ApiNotWatched } from "../../../gen/panoptes/api/v1/search_pb";
import type { Named } from "./types";

/** Nobody is looking at something any more, so nobody would notice if it changed. */
export interface NotWatched {
  /** The last moment in which somebody was. Not set if nobody ever has. */
  since?: Date;
  /** All who should be looking: eyes, and switches that an eye reads. One that isn't offline can't look there. */
  watchers: { who: Named; offline: boolean }[];
}

export interface OfflineEye {
  eye: Named;
  site: Named;
  since: Date;
}

export const notWatched = (from?: ApiNotWatched): NotWatched | undefined =>
  from && {
    since: from.since && timestampDate(from.since),
    watchers: from.watchers.map(({ who, offline }) => ({ who: { id: who?.id ?? "", name: who?.name ?? "" }, offline })),
  };
