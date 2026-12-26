import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport, type ServiceImpl } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { SameDeviceService, type SplitOff } from "../../../gen/panoptes/api/v1/same_device_pb";
import { Status } from "../../../gen/panoptes/api/v1/search_pb";
import { sameDeviceServer } from "./sameServer";

const noon = new Date(Date.UTC(2026, 11, 22, 12));
const apiWith = (calls: Partial<ServiceImpl<typeof SameDeviceService>>) => sameDeviceServer(createRouterTransport(({ service }) => service(SameDeviceService, calls)));

test("reads who is probably the same, with what isn't known left out", async () => {
  const api = apiWith({
    listLikelySame: ({ deviceIds }) => ({
      pairs: [
        { deviceId: deviceIds[0], other: { id: "b", name: "den" }, name: "den", sources: ["dhcp"], bothAtOnce: true, otherIp: "192.0.2.2", otherMac: "00:00:5e:00:53:02", otherVendor: "V" },
        { deviceId: deviceIds[1], other: { id: "c" }, sharedIps: ["192.0.2.3", "192.0.2.4"], eye: { id: "e", name: "east" } },
        { deviceId: deviceIds[1], other: { id: "g", name: "gate" }, listed: { byOther: true, interface: "ge-0/0/1", mac: "m", ip: "192.0.2.5" } },
        { deviceId: deviceIds[1], other: { id: "h", name: "host" }, listed: { mac: "m", ip: "192.0.2.5" } },
      ],
    }),
  });
  const pairs = await api.likelySame(["a", "d"]);
  expect(pairs.slice(2).map((p) => p.listed)).toEqual([{ byOther: true, name: "ge-0/0/1", mac: "m", ip: "192.0.2.5" }, { byOther: false, name: undefined, mac: "m", ip: "192.0.2.5" }]);
  expect(pairs.slice(0, 2)).toEqual([
    { id: "a", other: { id: "b", name: "den" }, name: "den", sharedIps: [], eye: undefined, atOnce: true, otherIp: "192.0.2.2", otherMac: "00:00:5e:00:53:02", otherVendor: "V" },
    { id: "d", other: { id: "c", name: "" }, name: undefined, sharedIps: ["192.0.2.3", "192.0.2.4"], eye: { id: "e", name: "east" }, atOnce: false, otherIp: undefined, otherMac: undefined, otherVendor: undefined },
  ]);
});

test("asks about nobody without a call, which the server would refuse", async () => {
  expect(await apiWith({}).likelySame([])).toEqual([]);
});

test("reads decisions, and leaves out what a newer server has decided", async () => {
  const at = timestampFromDate(noon);
  const other = { id: "b", name: "den" };
  const api = apiWith({
    listDecisions: () => ({
      decisions: [
        { decisionId: "1", decidedAt: at, decidedBy: "sam", what: { case: "merged", value: other }, macs: ["m"], canUndo: true },
        { decisionId: "2", decidedAt: at, what: { case: "splitOff", value: other }, ips: ["i"] },
        { decisionId: "3", decidedAt: at, what: { case: "splitFrom", value: other } },
        { decisionId: "4", decidedAt: at, what: { case: "keptApart", value: other } },
        { decisionId: "5", decidedAt: at },
        { decisionId: "6", decidedAt: at, itself: true, what: { case: "merged", value: other }, canUndo: true },
      ],
      device: {
        device: { id: "a", name: "den" }, status: Status.STALE, names: ["den"], tags: ["t"], macAddresses: [{ mac: "m", vendor: "V" }, { mac: "n", addressSpace: { id: "lab", name: "Lab" } }],
        ipAddresses: [{ ip: "i", mac: "m", addressSpace: { id: "lan", name: "LAN" } }, { ip: "j", addressSpace: { id: "lan", name: "LAN" } }],
      },
    }),
  });
  const { decisions, device } = await api.decisions("a");
  expect(decisions.map((d) => [d.id, d.what, d.by, d.canUndo, d.at])).toEqual([["1", "merged", "sam", true, noon], ["2", "split_off", "", false, noon], ["3", "split_from", "", false, noon], ["4", "kept_apart", "", false, noon], ["6", "merged", "", true, noon]]);
  expect(decisions.map((d) => d.itself)).toEqual([undefined, undefined, undefined, undefined, true]);
  const lan = { id: "lan", name: "LAN" };
  expect(device).toEqual({
    id: "a", name: "den", status: "stale", names: ["den"], tags: ["t"], macs: [{ mac: "m", vendor: "V", space: undefined }, { mac: "n", vendor: undefined, space: { id: "lab", name: "Lab" } }],
    ips: [{ ip: "i", mac: "m", space: lan }, { ip: "j", mac: undefined, space: lan }],
  });
});

test("splits off MAC addresses, and addresses without one", async () => {
  let asked: SplitOff | undefined;
  const shared = [{ ip: "i", addressSpace: { id: "lan", name: "LAN" }, from: timestampFromDate(noon), to: timestampFromDate(noon) }];
  const api = apiWith({
    splitDevice({ off }) {
      asked = off;
      return { newDeviceId: "n", decisionId: "d", shared };
    },
    previewSplit: () => ({ off: { device: { id: "", name: "den" } }, shared }),
    undoDecision: ({ decisionId }) => ({ decisionId: decisionId === "d" ? "" : "again", shared: decisionId === "d" ? shared : [] }),
  });
  const known = [{ ip: "i", space: { id: "lan", name: "LAN" }, from: noon, to: noon }];
  expect(await api.split("a", [{ mac: "m" }, { mac: "n", space: "lab" }, { ip: "i", space: "lan" }])).toEqual({ id: "n", decision: "d", shared: known });
  expect(await api.previewSplit("a", [{ mac: "m" }])).toMatchObject({ off: { name: "den" }, shared: known });
  expect(await api.undo("d")).toEqual({ decision: undefined, shared: known });
  expect(await api.undo("e")).toEqual({ decision: "again", shared: [] });
  expect(asked?.macs.map((m) => [m.mac, m.addressSpaceId])).toEqual([["m", ""], ["n", "lab"]]);
  expect(asked?.addresses.map((a) => [a.ip, a.addressSpaceId])).toEqual([["i", "lan"]]);
});
