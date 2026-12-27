import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { TopologyLink_Seen, TopologyLink_StpState, TopologyNode_Kind, TopologyService, WhatIfPulledResponse_Unknown_Reason as Reason, type WhatIfPulledRequest } from "../../../gen/panoptes/api/v1/topology_pb";
import { serverApi } from "./server";

const at = new Date("2026-03-01T12:00:00Z");

test("a site's map", async () => {
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(TopologyService, {
        listTopologySites: () => ({ sites: [{ site: { id: "s", name: "Office" }, polled: 2, devices: 9 }] }),
        getTopology: ({ siteId }) => ({
          site: { id: siteId, name: "Office" },
          nodes: [
            { nodeId: "1", name: "sw", kind: TopologyNode_Kind.SWITCH, polled: true, device: { id: "d", name: "sw" }, lastSeenAt: timestampFromDate(at), devices: 3, query: "q", ports: [{ port: "Gi1", devices: 3, query: "p", vlans: [{ vlan: 0, devices: 1 }, { name: "x" }], moreVlans: 2, neighbors: ["phone"] }], morePorts: 4, vlans: [{ vlan: 5, devices: 3, query: "v" }], moreVlans: 1 },
            { nodeId: "2", kind: 99 as TopologyNode_Kind, otherSite: { id: "o", name: "Lab" }, stale: true },
          ],
          links: [{ a: { nodeId: "1", port: "Gi1", members: ["Gi1/0/1", "Gi1/0/2"], speedBps: 1_000_000_000n }, b: { nodeId: "2" }, seen: TopologyLink_Seen.BOTH_ENDS, sources: ["lldp"], cables: 2, current: true, stpState: TopologyLink_StpState.BLOCKED, blockedBy: "2", stpReadAt: timestampFromDate(at) }, { seen: TopologyLink_Seen.ONE_END }],
          moreNodes: 5,
        }),
      });
    }),
  );
  expect(await api.sites()).toEqual([{ id: "s", name: "Office", polled: 2, devices: 9 }]);
  const map = await api.map("s");
  expect(map).toMatchObject({ site: { id: "s", name: "Office" }, moreNodes: 5, moreLinks: 0 });
  expect(map.nodes[0]).toMatchObject({ id: "1", kind: "switch", polled: true, device: { id: "d", name: "sw" }, lastSeen: at, morePorts: 4 });
  expect(map.nodes[0]).toMatchObject({ vlans: [{ id: 5, name: "", devices: 3, query: "v" }], moreVlans: 1, ports: [{ moreVlans: 2 }] });
  // VLAN 0 is one that somebody said, and not the same as none.
  expect(map.nodes[0]!.ports[0]!.vlans.map((v) => v.id)).toEqual([0, undefined]);
  expect(map.nodes[1]).toMatchObject({ kind: "unknown", otherSite: { id: "o", name: "Lab" }, stale: true });
  expect(map.links.map((l) => l.bothEnds)).toEqual([true, false]);
  expect(map.links[0]).toMatchObject({ a: { node: "1", port: "Gi1", members: ["Gi1/0/1", "Gi1/0/2"], bitsPerSecond: 1e9 }, b: { node: "2", port: "", members: [], bitsPerSecond: 0 }, cables: 2, current: true, stpState: "blocked", blockedBy: "2", stpReadAt: at });
});

test("what's pulled", async () => {
  const asked: WhatIfPulledRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(TopologyService, {
        whatIfPulled: (req) => {
          asked.push(req);
          return {
            devices: 3, atLeast: true, critical: 1, stack: 2, sitesRead: 5, stpBlocked: true, stpReadAt: timestampFromDate(at), quiet: 1, onlyRouterKnows: 5, anotherWayVlansUnknown: 4, goesBy: [{ nodeId: "4", name: "old", critical: true }],
            ways: [{ name: "sw", port: "Gi1", to: "sw-2", stpBlocked: true, stpUnknown: false }],
            groups: [{ nodeId: "1", name: "sw", through: "ap", devices: 3, more: 2, query: "q", ports: ["Gi1"], kinds: [{ type: "printer", devices: 3 }], vlans: [10], deviceId: "dev_ap", throughNodeId: "3", portsDeviceId: "dev_sw", may: true, list: [{ device: { id: "d", name: "door" }, critical: true, port: "Gi1", type: "printer", vlans: [10] }] }],
            apart: [{ id: "n", name: "North" }], gatewaySideUnknown: true,
            gateways: [{ name: "gw", address: "192.0.2.1", nodeId: "2", port: "Gi2", networks: ["192.0.2.0/24"], lostBy: 3, onlySaysSo: true, measured: true }],
            behind: [{ nodeId: "3", name: "ap", kind: TopologyNode_Kind.ACCESS_POINT, stale: true, lastSeenAt: timestampFromDate(at), devices: 3, deviceId: "dev_ap", port: "Gi3", on: "sw", onDeviceId: "dev_sw", vlans: [30] }],
            unknown: [{ reason: Reason.NO_WAY, network: "192.0.2.0/24", devices: 4 }, { reason: 99 as Reason, devices: 1 }, { reason: Reason.BETWEEN, devices: 7, through: "sw-far" }],
            eyes: [{ name: "eye", unknown: true, through: "sw-far" }],
            lag: { cables: 2, up: 2, left: 1 },
          };
        },
      });
    }),
  );
  const got = await api.pull({ siteId: "s", node: "1", port: "Gi1", other: { node: "3", port: "eth0" } });
  await api.pull({ deviceId: "d", port: "Gi2" });
  await api.pull({ siteId: "s", node: "1" });
  expect(asked.map(({ siteId, nodeId, deviceId, port, otherNodeId, otherPort }) => [siteId, nodeId, deviceId, port, otherNodeId, otherPort])).toEqual([
    ["s", "1", "", "Gi1", "3", "eth0"],
    ["", "", "d", "Gi2", "", ""],
    ["s", "1", "", "", "", ""],
  ]);
  expect(got).toMatchObject({ sitesRead: 5, devices: 3, atLeast: true, critical: 1, stack: 2, down: false, stpBlocked: true, stpReadAt: at, lag: { cables: 2, up: 2, left: 1 }, ways: [{ name: "sw", port: "Gi1", to: "sw-2", workedOut: false, stpBlocked: true, stpUnknown: false }] });
  expect(got.groups).toEqual([{ node: "1", name: "sw", through: "ap", devices: 3, more: 2, query: "q", ports: ["Gi1"], kinds: [{ type: "printer", devices: 3 }], vlans: [10], device: "dev_ap", throughNode: "3", portsOf: "dev_sw", may: true, list: [{ device: { id: "d", name: "door" }, critical: true, known: false, port: "Gi1", type: "printer", vlans: [10] }] }]);
  expect(got.gateways).toMatchObject([{ name: "gw", node: "2", port: "Gi2", lostBy: 3, onlySaysSo: true, measured: true, guessedFor: [], pulled: false }]);
  expect(got.behind).toEqual([{ node: "3", name: "ap", kind: "access_point", read: false, stale: true, lastSeen: at, devices: 3, picked: false, critical: false, wayUnknown: false, device: "dev_ap", port: "Gi3", on: "sw", onDevice: "dev_sw", vlans: [30] }]);
  expect(got.sideUnknown).toBe(true);
  expect(got.apart).toEqual([{ id: "n", name: "North" }]);
  expect(got).toMatchObject({ quiet: 1, onlyRouterKnows: 5, vlansUnknown: 4, goesBy: [{ node: "4", name: "old", critical: true }] });
  // A reason that this page doesn't know yet is still said.
  expect(got.unknown).toEqual([{ reason: "no_way", network: "192.0.2.0/24", devices: 4 }, { reason: "other", network: "", devices: 1 }, { reason: "between", network: "", devices: 7, notRead: "sw-far" }]);
  expect(got.eyes).toEqual([{ name: "eye", unknown: true, networks: [], switches: [], notRead: "sw-far" }]);
});
