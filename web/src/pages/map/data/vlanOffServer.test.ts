import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import {
  TopologyNode_Kind as Kind, TopologyService, WhatIfPulledResponse_Device_Fate as Fate, WhatIfPulledResponse_Device_Service as Service, WhatIfPulledResponse_Need_From as From, WhatIfPulledResponse_Need_Shared as Shared,
  WhatIfPulledResponse_Nobody as Nobody,
} from "../../../gen/panoptes/api/v1/topology_pb";
import { serverApi } from "./server";
import type { Pulled } from "./types";

/** What the page gets of an answer, and which VLAN the server was asked about. */
async function read(answer: object): Promise<{ got: Pulled; vlans: number[] }> {
  const vlans: number[] = [];
  const api = serverApi(createRouterTransport(({ service }) => service(TopologyService, { whatIfPulled: (req) => (vlans.push(req.vlan), answer) })));
  await api.pull({ deviceId: "sw", port: "Gi1" });
  await api.pull({ siteId: "s", node: "", vlan: 20 });
  return { got: await api.pull({ deviceId: "sw", port: "Gi1", vlan: 20 }), vlans };
}

test("a VLAN is asked about, and everything about it is read", async () => {
  const machine = { nodeId: "n", name: "core", kind: Kind.ROUTER, deviceId: "dev_core", port: "1:1", on: "core", onDeviceId: "dev_core", address: "10.20.0.1" };
  const { got, vlans } = await read({
    devices: 2, groups: [{ nodeId: "n", devices: 3, lose: 1, part: 2, list: [{ device: { id: "a", name: "pc" }, port: "1", fate: Fate.LOSES, keeps: [99], tagged: true, address: "10.20.0.7" }] }],
    gateways: [{ name: "core", address: "10.20.0.1", pulled: true, deviceId: "dev_core" }], eyes: [{ name: "eye", onlyHears: true, onlyOne: true }],
    vlanOff: {
      vlan: 20, name: "servers", lose: 1, loseRestUnknown: 2, mayLose: 3, nobody: Nobody.SEEN, othersUnknown: true, serversWithoutPlace: ["dhcp-02"], untagged: true, twoParts: true, mayGoOnTo: ["sw-far"],
      servers: [{
        device: { device: { id: "d", name: "dhcp-1" }, critical: true, port: "1:7", type: "general purpose", fate: Fate.CUT_OFF, address: "10.20.0.12", services: [Service.DHCP, Service.DNS, Service.DIRECTORY, Service.SIGN_IN, Service.FILES, Service.DATABASE, Service.WEB, 99] },
        on: "sw-1", onDeviceId: "dev_sw-1",
        needs: [
          { from: From.SCOPES, probably: true, number: 14, networks: [{ cidr: "10.30.0.0/22", number: 412 }], shared: Shared.ONLY_ONE }, { from: From.HEARD, number: 1 }, { from: From.SIGN_INS, number: 640 },
          { from: From.DNS, number: 2, shared: Shared.BOTH_LOST }, { from: 99, number: 5 }, { from: From.SCOPES, number: 1, shared: Shared.ONE_OF_TWO }, { from: From.SCOPES, number: 1, shared: Shared.PARTNER_UNKNOWN },
        ],
      }],
      routers: [{ machine, defaultRoute: true }], managed: { switches: 1, accessPoints: 2, list: [machine] }, wifi: [{ name: "Guests", on: { accessPoints: 1, list: [machine] } }], scopes: [{ network: "10.20.0.0/22", givenOut: 214 }],
      quietPorts: { ports: 14, list: [{ switch: { id: "dev_sw-1", name: "sw-1" }, port: "9", device: { device: { id: "v", name: "vm-host" }, type: "general purpose" } }] },
      sites: [{ id: "m", name: "Main" }], otherParts: [{ switch: { id: "h", name: "sw-h" }, sites: [{ id: "x", name: "Harbor" }], devices: 14 }],
    },
  });
  expect(vlans).toEqual([0, 20, 20]);
  expect(got.groups[0]).toMatchObject({ lose: 1, part: 2, list: [{ inVlan: { fate: "loses", keeps: [99], tagged: true, address: "10.20.0.7", services: [] } }] });
  expect(got.gateways[0]!.device).toBe("dev_core");
  expect(got.eyes[0]).toMatchObject({ onlyHears: true, onlyOne: true });
  const core = { node: "n", name: "core", kind: "router", device: "dev_core", port: "1:1", on: "core", onDevice: "dev_core", address: "10.20.0.1" };
  expect(got.off).toMatchObject({
    vlan: 20, lose: 1, loseRestUnknown: 2, mayLose: 3, nobody: "seen", othersUnknown: true, serversWithoutPlace: ["dhcp-02"], untagged: true, twoParts: true, mayGoOnTo: ["sw-far"],
    routers: [{ machine: core, defaultRoute: true }], managed: { switches: 1, accessPoints: 2, list: [core] }, wifi: [{ name: "Guests", on: { switches: 0, accessPoints: 1, list: [core] } }], scopes: [{ network: "10.20.0.0/22", givenOut: 214 }],
    quietPorts: { ports: 14, list: [{ switch: { id: "dev_sw-1", name: "sw-1" }, port: "9", device: { id: "v", name: "vm-host" }, type: "general purpose" }] },
    sites: [{ id: "m", name: "Main" }], otherParts: [{ switch: { id: "h", name: "sw-h" }, sites: [{ id: "x", name: "Harbor" }], devices: 14 }],
  });
  const [server] = got.off!.servers;
  expect(server).toMatchObject({ on: { id: "dev_sw-1", name: "sw-1" }, device: { device: { id: "d", name: "dhcp-1" }, critical: true, port: "1:7", inVlan: { fate: "cut_off", address: "10.20.0.12" } } });
  // What this page doesn't know yet is left out.
  expect(server!.device.inVlan!.services).toEqual(["dhcp", "dns", "directory", "sign_in", "files", "database", "web"]);
  expect(server!.needs.map((n) => [n.from, n.number, n.shared, n.probably])).toEqual([
    ["scopes", 14, "only_one", true], ["heard", 1, undefined, false], ["sign_ins", 640, undefined, false], ["dns", 2, "both_lost", false], ["scopes", 1, "one_of_two", false], ["scopes", 1, "partner_unknown", false],
  ]);
  expect(server!.needs[0]!.networks).toEqual([{ cidr: "10.30.0.0/22", number: 412 }]);
});

test("without a VLAN, nothing is said about one, and nobody can be nobody for three reasons", async () => {
  const { got } = await read({ devices: 1, groups: [{ nodeId: "n", devices: 1, list: [{ device: { id: "a", name: "pc" } }] }] });
  expect(got.off).toBeUndefined();
  expect(got.groups[0]!.list[0]!.inVlan).toBeUndefined();
  for (const [from, is] of [[Nobody.PROVEN, "proven"], [Nobody.SEEN, "seen"], [Nobody.KNOWS, "unknown"], [Nobody.UNSPECIFIED, undefined]] as const) expect((await read({ vlanOff: { vlan: 20, nobody: from } })).got.off!.nobody).toBe(is);
});
