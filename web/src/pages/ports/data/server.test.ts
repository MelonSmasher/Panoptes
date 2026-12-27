import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { GetSwitchResponse_Role as Role } from "../../../gen/panoptes/api/v1/device_pb";
import { PortChange_What as What, PortMismatch, PortService, PortState, type ListPortsRequest } from "../../../gen/panoptes/api/v1/port_pb";
import { serverApi } from "./server";

const at = (time: string) => new Date(`2026-03-01T${time}Z`);
const stamp = (time: string) => timestampFromDate(at(time));

test("asks with every filter, and says all that the server says of a port", async () => {
  const asked: ListPortsRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(PortService, {
        listPorts: (req) => {
          asked.push(req);
          return {
            ports: [
              {
                switch: { id: "d", name: "sw" }, site: { id: "s", name: "Office" }, state: PortState.UP, query: "q", mismatches: [PortMismatch.VLAN, 99 as PortMismatch, PortMismatch.DUPLEX],
                port: {
                  name: "Gi1", alias: "rack", description: "GigabitEthernet1", lag: "lag1", speedBps: 1_000_000_000n, duplex: "half", pvid: 7, taggedVlans: [20, 30], role: Role.UPLINK, leadsTo: { id: "e", name: "far" }, attachedCount: 4, errors: { count: 12n, damaged: 9n },
                  linkSince: { after: stamp("10:00:00"), by: stamp("10:05:00") }, adminStatusSince: { by: stamp("09:00:00") },
                  neighbors: [{ name: "far", mac: "00:00:5e:00:53:01", port: "00:00:5e:00:53:02", device: { device: { id: "e", name: "far" }, port: "24" } }, { mac: "00:00:5e:00:53:03", known: { id: "k", name: "phone" } }],
                },
                otherEnd: { asOf: stamp("09:05:00"), port: { device: { id: "e", name: "far" }, port: "24" }, speedBps: 1_000_000_000n, duplex: "full", untaggedVlans: [1] },
                lastHost: { device: { id: "h", name: "tank" }, mac: "00:00:5e:00:53:04", vlan: 7, from: stamp("08:00:00"), lastSeenAt: stamp("11:00:00"), current: true }, asOf: stamp("11:30:00"), watchedSince: stamp("07:00:00"),
              },
              { switch: { name: "new" }, state: PortState.SWITCHED_OFF, port: { name: "2", untaggedVlans: [5], pvid: 6, duplex: "strange", adminStatusSince: { by: stamp("09:00:00") }, linkSince: { by: stamp("07:00:00") } } },
              { switch: { name: "new" }, state: 99 as PortState, port: { name: "3" } },
            ],
            nextCursor: "3", exportLimit: 50, total: 9, up: 4, down: 3, switchedOff: 1, unsure: 2,
          };
        },
      });
    }),
  );
  const page = await api.ports({ siteId: "s", switchId: "d", text: "rack", state: "down", freeDays: 90, vlan: 30, neighbor: "ap", mismatches: ["speed", "duplex"], withErrors: true }, { cursor: "100", size: 3 });
  expect(asked[0]).toMatchObject({ siteId: "s", deviceId: "d", text: "rack", state: PortState.DOWN, freeDays: 90, vlan: 30, neighbor: "ap", mismatches: [PortMismatch.SPEED, PortMismatch.DUPLEX], withErrors: true, cursor: "100", pageSize: 3 });
  expect(page).toMatchObject({ next: "3", total: 9, states: { up: 4, down: 3, switched_off: 1 }, unsure: 2, fileLimit: 50 });
  const [first, second, third] = page.ports;
  expect(first).toEqual({
    switch: { id: "d", name: "sw" }, site: { id: "s", name: "Office" }, name: "Gi1", alias: "rack", description: "GigabitEthernet1", lag: "lag1", state: "up", since: { after: at("10:00:00"), by: at("10:05:00") },
    // Its other end is compared without the PVID.
    bitsPerSecond: 1e9, duplex: "half", untagged: [], tagged: [20, 30], uplink: true, leadsTo: { id: "e", name: "far" }, query: "q",
    neighbors: [{ name: "far", mac: "00:00:5e:00:53:01", port: "24", device: { id: "e", name: "far" } }, { name: "", mac: "00:00:5e:00:53:03", port: "", device: { id: "k", name: "phone" } }],
    otherEnd: { asOf: at("09:05:00"), at: { device: { id: "e", name: "far" }, port: "24" }, bitsPerSecond: 1e9, duplex: "full", untagged: [1], tagged: [] }, mismatches: ["vlan", "duplex"],
    lastHost: { device: { id: "h", name: "tank" }, mac: "00:00:5e:00:53:04", vlan: 7, from: at("08:00:00"), to: undefined, lastSeen: at("11:00:00"), current: true }, devices: 4, asOf: at("11:30:00"), watchedSince: at("07:00:00"), errors: { count: 12, damaged: 9 },
  });
  // One that's switched off has been like that since somebody did it, and not since its cable went.
  expect(second).toMatchObject({ state: "switched_off", since: { after: undefined, by: at("09:00:00") }, untagged: [5], duplex: "", uplink: false, lastHost: undefined, otherEnd: undefined });
  expect(third!.state).toBeUndefined();
  expect(second!.asOf).toBeUndefined();
});

test("asks for nothing that isn't chosen", async () => {
  let asked: ListPortsRequest | undefined;
  const api = serverApi(createRouterTransport(({ service }) => service(PortService, { listPorts: (req) => ((asked = req), {}) })));
  expect(await api.ports({}, {})).toEqual({ ports: [], next: undefined, total: 0, states: { up: 0, down: 0, switched_off: 0 }, unsure: 0, fileLimit: 0 });
  expect(asked).toMatchObject({ siteId: "", deviceId: "", text: "", state: PortState.UNSPECIFIED, freeDays: 0, vlan: 0, neighbor: "", mismatches: [], withErrors: false, cursor: "", pageSize: 0 });
});

test("a neighbor counts once, whatever it says of itself, and a port without a tag has its PVID", async () => {
  const known = { id: "k", name: "ap-lobby" };
  const neighbors = [
    { protocol: "lldp", name: "ap-lobby.example.com", mac: "00:00:5e:00:53:01", known },
    { protocol: "cdp", name: "ap-lobby", port: "eth0", known },
    { protocol: "lldp", name: "", mac: "00:00:5e:00:53:02" },
    { protocol: "cdp", name: "phone-7", mac: "00:00:5E:00:53:02" },
    { protocol: "lldp", name: "other" },
    { protocol: "cdp", name: "Other", port: "2" },
    { protocol: "lldp" },
    // Two of a kind, with the name that they came with.
    { protocol: "lldp", name: "switch", mac: "00:00:5e:00:53:03" },
    { protocol: "lldp", name: "switch", mac: "00:00:5e:00:53:04" },
  ];
  const api = serverApi(createRouterTransport(({ service }) => service(PortService, { listPorts: () => ({ ports: [{ port: { name: "1", pvid: 7, neighbors } }] }) })));
  const [port] = (await api.ports({}, {})).ports;
  expect(port!.neighbors).toEqual([
    { name: "ap-lobby.example.com", mac: "00:00:5e:00:53:01", port: "eth0", device: known },
    { name: "phone-7", mac: "00:00:5e:00:53:02", port: "", device: undefined },
    { name: "other", mac: "", port: "2", device: undefined },
    { name: "", mac: "", port: "", device: undefined },
    { name: "switch", mac: "00:00:5e:00:53:03", port: "", device: undefined },
    { name: "switch", mac: "00:00:5e:00:53:04", port: "", device: undefined },
  ]);
  expect(port!.untagged).toEqual([7]);
});

test("the history of a port", async () => {
  const asked: unknown[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(PortService, {
        listPortHosts: ({ deviceId, port, cursor }) => (asked.push([deviceId, port, cursor]), { hosts: [{ mac: "00:00:5e:00:53:04", from: stamp("08:00:00"), to: stamp("09:00:00"), lastSeenAt: stamp("08:55:00") }], nextCursor: "100" }),
        listPortChanges: ({ deviceId, port, cursor }) => (
          asked.push([deviceId, port, cursor]),
          { changes: [{ what: What.DOWN, since: { after: stamp("08:00:00"), by: stamp("08:05:00") } }, { what: 99 as What, since: { by: stamp("07:00:00") } }, { what: What.SWITCHED_ON, since: { by: stamp("06:00:00") } }], leftOut: 12 }
        ),
      });
    }),
  );
  const where = { switchId: "d", port: "Gi1" };
  expect(await api.hosts(where)).toEqual({ hosts: [{ device: { id: "", name: "" }, mac: "00:00:5e:00:53:04", vlan: undefined, from: at("08:00:00"), to: at("09:00:00"), lastSeen: at("08:55:00"), current: false }], next: "100" });
  expect(await api.changes(where, "100")).toEqual({ changes: [{ what: "down", since: { after: at("08:00:00"), by: at("08:05:00") } }, { what: "switched_on", since: { after: undefined, by: at("06:00:00") } }], next: undefined, leftOut: 12 });
  expect(asked).toEqual([["d", "Gi1", ""], ["d", "Gi1", "100"]]);
});

test("the file has the same filters, by the names that the server knows", () => {
  const api = serverApi(createRouterTransport(() => {}));
  expect(api.fileUrl({})).toBe("/api/v1/export/ports?format=csv");
  expect(api.fileUrl({ siteId: "s", switchId: "a b&c", text: "rack 2", state: "switched_off", freeDays: 90, vlan: 30, neighbor: "ap-", mismatches: ["vlan", "speed"], withErrors: true })).toBe(
    "/api/v1/export/ports?site_id=s&device_id=a+b%26c&text=rack+2&state=switched_off&free_days=90&vlan=30&neighbor=ap-&with_errors=true&mismatches=vlan&mismatches=speed&format=csv",
  );
});

test("the VLANs of a site", async () => {
  let asked = "";
  const vlan = { id: 30, wifiNames: ["Courtyard"], moreWifiNames: 2, names: ["Guests", "guest"], moreNames: 2, networks: [{ cidr: "198.51.100.16/29", name: "guest" }], moreNetworks: 1, untaggedPorts: 4, taggedPorts: 3, switches: 5, devices: 6, query: "vlan:30" };
  const api = serverApi(createRouterTransport(({ service }) => service(PortService, { listVlans: ({ siteId }) => ((asked = siteId), { vlans: [vlan, { id: 99 }] }) })));
  expect(await api.vlans("s")).toEqual([vlan, { id: 99, wifiNames: [], moreWifiNames: 0, names: [], moreNames: 0, networks: [], moreNetworks: 0, untaggedPorts: 0, taggedPorts: 0, switches: 0, devices: 0, query: "" }]);
  expect(asked).toBe("s");
});
