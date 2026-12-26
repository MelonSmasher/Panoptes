import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import { SameDeviceService, type Decision as ApiDecision, type DeviceOutline, type SharedTime as ApiSharedTime } from "../../../gen/panoptes/api/v1/same_device_pb";
import { Status as ApiStatus, type Named as ApiNamed } from "../../../gen/panoptes/api/v1/search_pb";
import type * as t from "./same";
import type { Named, Status } from "./types";

/** Asks the server, and is the only place that knows its messages about devices that are one. */
export function sameDeviceServer(transport: Transport): t.SameDeviceApi {
  const same = createClient(SameDeviceService, transport);
  return {
    async likelySame(deviceIds, signal) {
      if (deviceIds.length === 0) return [];
      const { pairs } = await same.listLikelySame({ deviceIds }, { signal });
      return pairs.map(({ deviceId, other, otherIp, otherMac, otherVendor, name, sharedIps, eye, listed, bothAtOnce }) => ({
        id: deviceId, other: named(other), otherIp: otherIp || undefined, otherMac: otherMac || undefined, otherVendor: otherVendor || undefined,
        name: name || undefined, sharedIps, eye: eye && named(eye), atOnce: bothAtOnce,
        listed: listed && { byOther: listed.byOther, name: listed.interface || undefined, mac: listed.mac, ip: listed.ip },
      }));
    },
    async decisions(deviceId, signal) {
      const { decisions, device } = await same.listDecisions({ deviceId }, { signal });
      return { decisions: decisions.flatMap(decision), device: outline(device) };
    },
    async previewMerge(deviceId, otherDeviceId, signal) {
      const { merged, swapped } = await same.previewMerge({ deviceId, otherDeviceId }, { signal });
      return { merged: outline(merged), swapped };
    },
    async merge(deviceId, otherDeviceId) {
      const done = await same.mergeDevices({ deviceId, otherDeviceId });
      return { id: done.deviceId, decision: done.decisionId };
    },
    keepApart: async (deviceId, otherDeviceId) => (await same.keepApart({ deviceId, otherDeviceId })).decisionId,
    async previewSplit(deviceId, off, signal) {
      const then = await same.previewSplit({ deviceId, off: splitOff(off) }, { signal });
      return { off: outline(then.off), shared: then.shared.map(sharedTime) };
    },
    async split(deviceId, off) {
      const done = await same.splitDevice({ deviceId, off: splitOff(off) });
      return { id: done.newDeviceId, decision: done.decisionId, shared: done.shared.map(sharedTime) };
    },
    async undo(decisionId) {
      const done = await same.undoDecision({ decisionId });
      return { decision: done.decisionId || undefined, shared: done.shared.map(sharedTime) };
    },
  };
}

const splitOff = (parts: t.Part[]) => ({
  macs: parts.flatMap(({ mac, space = "" }) => (mac ? [{ mac, addressSpaceId: space }] : [])),
  addresses: parts.flatMap(({ ip, space = "" }) => (ip ? [{ ip, addressSpaceId: space }] : [])),
});

const statuses: Partial<Record<ApiStatus, Status>> = {
  [ApiStatus.ACTIVE]: "active",
  [ApiStatus.STALE]: "stale",
  [ApiStatus.PROVISIONAL]: "provisional",
  [ApiStatus.RETIRED]: "retired",
};

const named = (from?: ApiNamed): Named => ({ id: from?.id ?? "", name: from?.name ?? "" });

const sharedTime = ({ ip, addressSpace, from, to }: ApiSharedTime): t.SharedTime => ({
  ip, space: named(addressSpace), from: from ? timestampDate(from) : new Date(0), to: to ? timestampDate(to) : new Date(0),
});

function outline(from?: DeviceOutline): t.Outline {
  return {
    ...named(from?.device),
    status: statuses[from?.status ?? ApiStatus.ACTIVE] ?? "active",
    names: from?.names ?? [],
    macs: (from?.macAddresses ?? []).map(({ mac, vendor, addressSpace }) => ({ mac, vendor: vendor || undefined, space: addressSpace && named(addressSpace) })),
    ips: (from?.ipAddresses ?? []).map(({ ip, mac, addressSpace }) => ({ ip, mac: mac || undefined, space: named(addressSpace) })),
    tags: from?.tags ?? [],
  };
}

const kinds = { merged: "merged", splitOff: "split_off", splitFrom: "split_from", keptApart: "kept_apart" } as const;

/** One of a kind that this app doesn't know, from a newer server, is left out. */
function decision({ decisionId, decidedAt, decidedBy, what, macs, ips, canUndo, itself }: ApiDecision): t.Decision[] {
  if (!what.case) return [];
  return [{ id: decisionId, at: decidedAt ? timestampDate(decidedAt) : new Date(0), by: decidedBy, what: kinds[what.case], other: named(what.value), macs, ips, canUndo, itself: itself || undefined }];
}
