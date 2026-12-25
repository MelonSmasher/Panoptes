import { Code, ConnectError } from "@connectrpc/connect";
import { mostAtOnce, type LeftAlone, type ManyApi, type ManyChange } from "../many";
import type { SampleDevice } from "./devices";

const nobody: LeftAlone = { total: 0, devices: [] };
const same = (a: string) => (b: string) => a.toLowerCase() === b.toLowerCase();

/** Changes many of the made-up devices at once, and takes that back, as the server does. */
export function sampleMany(devices: SampleDevice[], ids: (query: string) => string[], now: () => Date): ManyApi {
  const batches = new Map<string, { change: ManyChange; changed: { device: SampleDevice; tags: string[]; known: boolean }[] }>();
  return {
    async found(query) {
      const all = ids(query);
      if (all.length > mostAtOnce) throw new ConnectError(`that finds ${all.length} devices, and up to ${mostAtOnce} can be changed at once`, Code.FailedPrecondition);
      return all;
    },
    async changeMany(chosen, change) {
      if ("whose" in change) {
        const batch = `batch_${batches.size + 1}`;
        batches.set(batch, { change, changed: devices.filter((d) => chosen.includes(d.id)).map((device) => ({ device, tags: device.edits.tags, known: device.edits.known })) });
        return { batch, changed: chosen.length, unchanged: 0, left: nobody };
      }
      const changed = devices
        .filter(({ id, edits: { tags, known } }) => {
          if (!chosen.includes(id)) return false;
          if ("known" in change) return known !== change.known;
          return "addTag" in change ? !tags.some(same(change.addTag)) : tags.some(same(change.removeTag));
        })
        .map((device) => ({ device, tags: device.edits.tags, known: device.edits.known }));
      for (const { device } of changed) {
        const { edits } = device;
        if ("known" in change) edits.known = change.known;
        else edits.tags = "addTag" in change ? [...edits.tags, change.addTag].toSorted() : edits.tags.filter((tag) => !same(change.removeTag)(tag));
        device.timeline.unshift({ kind: "edited", at: now(), by: "you", fields: ["known" in change ? "known" : "tags"], together: { others: changed.length - 1, change, undone: false } });
      }
      const batch = changed.length > 0 ? `batch_${batches.size + 1}` : "";
      if (batch) batches.set(batch, { change, changed });
      return { batch, changed: changed.length, unchanged: chosen.length - changed.length, left: nobody };
    },
    async undoMany(id) {
      const batch = batches.get(id);
      if (!batch) throw new ConnectError("somebody has taken that back already", Code.FailedPrecondition);
      batches.delete(id);
      for (const { device, tags, known } of batch.changed) Object.assign(device.edits, { tags, known });
      return { changed: batch.changed.length, left: nobody };
    },
  };
}
