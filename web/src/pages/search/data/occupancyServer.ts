import type { RangeOccupancy as ApiRange } from "../../../gen/panoptes/api/v1/occupancy_pb";
import type { RangeOccupancy } from "./occupancy";
import { notWatched } from "./watching";

/** A range as the pages have it. The server sends a list for each number, and the pages want one entry for each part. */
export function occupied(from: ApiRange): RangeOccupancy {
  const { rangeId: id, cidr, inUse, newToday: isNew, wrong, gone, partPrefix, partsInUse, partsNew, partsWrong, partsGone, partsOpenPorts, marks } = from;
  const named = (of?: { id: string; name: string }) => ({ id: of?.id ?? "", name: of?.name ?? "" });
  return {
    id, cidr, inUse, isNew, wrong, gone, partPrefix,
    site: named(from.site),
    space: named(from.addressSpace),
    notWatched: notWatched(from.notWatched),
    parts: partsInUse.map((n, i) => ({ inUse: n, isNew: partsNew[i] ?? 0, wrong: partsWrong[i] ?? 0, gone: partsGone[i] ?? 0, openPorts: partsOpenPorts[i] ?? 0 })),
    // One that's nowhere in the range has no place to point at.
    marks: marks.filter((m) => m.part < partsInUse.length).map(({ part, ip, device, wrong, newToday }) => ({ part, ip, device: named(device), wrong, isNew: newToday })),
  };
}
