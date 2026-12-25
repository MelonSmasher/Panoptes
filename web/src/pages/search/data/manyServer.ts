import type { MessageInitShape } from "@bufbuild/protobuf";
import { createClient, type Transport } from "@connectrpc/connect";
import { DeviceService, LeftAlone_Why, type LeftAlone as ApiLeft, type TimelineEntry_Together, type UpdateDevicesRequestSchema } from "../../../gen/panoptes/api/v1/device_pb";
import { SearchService } from "../../../gen/panoptes/api/v1/search_pb";
import { WhoseService } from "../../../gen/panoptes/api/v1/whose_pb";
import { wireOwnership } from "../../../api/whose";
import type { Together } from "./types";
import type { LeftAlone, ManyApi, ManyChange, WhyAlone } from "./many";

const whys: Partial<Record<LeftAlone_Why, WhyAlone>> = {
  [LeftAlone_Why.HIDDEN]: "hidden",
  [LeftAlone_Why.GONE]: "gone",
  [LeftAlone_Why.MERGED_OR_SPLIT]: "merged",
  [LeftAlone_Why.CHANGED_SINCE]: "changed",
  [LeftAlone_Why.TOO_MANY_TAGS]: "full",
  [LeftAlone_Why.SAID_AGAIN]: "again",
};

const left = (all: ApiLeft | undefined): LeftAlone => ({
  total: all?.total ?? 0,
  devices: (all?.devices ?? []).map(({ device, why }) => ({ device: { id: device?.id ?? "", name: device?.name ?? "" }, why: whys[why] ?? "other" })),
});

function changeOf(change: Exclude<ManyChange, { whose: unknown }>): MessageInitShape<typeof UpdateDevicesRequestSchema>["change"] {
  if ("addTag" in change) return { case: "addTag", value: change.addTag };
  if ("removeTag" in change) return { case: "removeTag", value: change.removeTag };
  return { case: "known", value: change.known };
}

export function manyServer(transport: Transport): ManyApi {
  const search = createClient(SearchService, transport);
  const devices = createClient(DeviceService, transport);
  const whose = createClient(WhoseService, transport);
  return {
    found: async (query) => (await search.listFound({ query })).deviceIds,
    async changeMany(deviceIds, change) {
      if ("whose" in change) {
        const done = await whose.setWhose({ deviceIds, ownership: wireOwnership[change.whose] });
        return { batch: done.batchId, changed: done.changed, unchanged: done.unchanged, left: left(done.leftAlone) };
      }
      const done = await devices.updateDevices({ deviceIds, change: changeOf(change) });
      return { batch: done.batchId, changed: done.changed, unchanged: done.unchanged, left: left(done.leftAlone) };
    },
    async undoMany(batchId) {
      const done = await devices.undoUpdateDevices({ batchId });
      return { changed: done.changed, left: left(done.leftAlone) };
    },
  };
}

/** What was done to a device together with others. Something newer than this app is just an edit. */
export function together(from: TimelineEntry_Together | undefined): Together | undefined {
  const { others = 0, undone = false, what } = from ?? {};
  switch (what?.case) {
    case "tagAdded":
      return { others, undone, change: { addTag: what.value } };
    case "tagRemoved":
      return { others, undone, change: { removeTag: what.value } };
    case "known":
      return { others, undone, change: { known: what.value } };
  }
  return undefined;
}
