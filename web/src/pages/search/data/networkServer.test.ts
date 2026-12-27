import { create } from "@bufbuild/protobuf";
import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { expect, test } from "vitest";
import { ListConnectedResponseSchema, ListWaitingAddressesResponseSchema, Device_LocationSchema, GetSwitchResponse_Role, GetSwitchResponseSchema, TimelineEntry_MovedSchema } from "../../../gen/panoptes/api/v1/device_pb";
import { connected, location, move, switchPorts, waiting } from "./networkServer";

const at = new Date("2026-03-01T12:00:00Z");
const when = timestampFromDate(at);
const port = { device: { id: "sw", name: "sw-1" }, port: "Gi1" };

test("where a device is plugged in", () => {
  const from = create(Device_LocationSchema, { port, vlan: 0, vlanName: "v", mac: "00:00:5e:00:53:01", from: when, lastSeenAt: when, current: true, neighbors: [{ protocol: "lldp", name: "phone", capabilities: ["telephone"], device: port }] });
  expect(location(from)).toEqual({
    at: port,
    vlan: 0,
    vlanName: "v",
    mac: "00:00:5e:00:53:01",
    from: at,
    to: undefined,
    lastSeen: at,
    current: true,
    several: false,
    onAccessPoint: false,
    onRadio: false,
    wifiNames: [],
    learnedWifiNames: [],
    taughtWifiNames: [],
    accessPointWifiNames: [],
    moreAccessPointWifiNames: false,
    neighbors: [{ protocol: "lldp", name: "phone", description: "", capabilities: ["telephone"], port: "", mac: "", ips: [], device: port }],
  });
  expect(location(create(Device_LocationSchema, { port, speedBps: 100_000_000n, duplex: "half", portDescription: "Room 2.114" }))).toMatchObject({ bitsPerSecond: 1e8, duplex: "half", written: "Room 2.114" });
  const phone = create(Device_LocationSchema, { port, neighbors: [{ med: { deviceClass: 3, maker: "Example", model: "EX 411", hardwareRevision: "1", firmwareRevision: "5.9.0", softwareRevision: "5.9.7", serialNumber: "X-77", assetId: "A-1", itsOwn: true } }] });
  expect(location(phone).neighbors[0]!.med).toEqual({ itsOwn: true, phone: true, maker: "Example", model: "EX 411", hardware: "1", firmware: "5.9.0", software: "5.9.7", serial: "X-77", asset: "A-1" });
  const loft = create(Device_LocationSchema, { port, wifiNames: ["Guests"], behind: { device: { name: "ap-loft" }, accessPoint: true, notRead: true, otherAccessPoints: [{ id: "b", name: "ap-barn" }] } });
  expect(location(loft).wifiNames).toEqual(["Guests"]);
  expect(location(create(Device_LocationSchema, { port, accessPointWifiNames: ["Guests", "Home"] })).accessPointWifiNames).toEqual(["Guests", "Home"]);
  expect(location(loft).behind).toEqual({ device: { id: "", name: "ap-loft" }, type: undefined, silent: false, accessPoint: true, notRead: true, others: [{ id: "b", name: "ap-barn" }] });
  const roamed = create(TimelineEntry_MovedSchema, { from: port, to: port, roamed: true, fromAccessPoint: { id: "a", name: "ap-1" }, toAccessPoint: { name: "ap-2" } });
  expect(move(roamed)).toMatchObject({ roamed: true, fromPoint: { id: "a", name: "ap-1" }, toPoint: { id: "", name: "ap-2" } });
  expect(move(create(TimelineEntry_MovedSchema, { to: port, toVlan: 30, roamed: true }))).toEqual({ from: undefined, fromVlan: undefined, to: port, toVlan: 30, roamed: true });
});

test("a switch's ports", () => {
  const answer = switchPorts(
    create(GetSwitchResponseSchema, {
      systemName: "sw",
      portsReadAt: when,
      startedAt: when,
      spanningTree: { root: { id: "r1", name: "sw-core" }, isRoot: false, rootMac: "02:00:5e:00:01:01", rootPriority: 4096, rootPort: "Gi2", topologyChangedAt: when, multipleTrees: true },
      vlans: [{ id: 30, name: "v", addresses: [{ address: "198.51.100.18/29", down: true }] }],
      ports: [
        { name: "Gi1", physical: true, adminStatus: "up", status: "up", speedBps: 1_000_000_000n, duplex: "full", taggedVlans: [30], role: GetSwitchResponse_Role.EDGE, attached: [{ mac: "00:00:5e:00:53:01", current: true, lastSeenAt: when }], attachedCount: 9, errors: { count: 1240n, damaged: 1100n }, power: { state: "delivering", class: 0, milliwatts: 6200 }, spanningTree: { state: "blocking", since: when, rootPort: false } },
        { name: "Gi2", role: GetSwitchResponse_Role.UPLINK, roleReason: "neighbor", leadsTo: { id: "x", name: "sw-2" }, spanningTree: { state: "forwarding", since: when, rootPort: true } },
        { name: "Gi3", duplex: "unknown" },
      ],
      powerUnits: [{ unit: 2, usedWatts: 210, capacityWatts: 740 }],
    }),
  );
  expect(answer).toMatchObject({ name: "sw", portsRead: at, started: at, vlans: [{ id: 30, name: "v", addresses: [{ address: "198.51.100.18/29", down: true }] }], spanningTree: { root: { id: "r1", name: "sw-core" }, isRoot: false, rootMac: "02:00:5e:00:01:01", rootPriority: 4096, rootPort: "Gi2", topologyChanged: at, multipleTrees: true } });
  expect(answer.hostsRead).toBeUndefined();
  expect(answer.ports.map((p) => p.role)).toEqual(["edge", "uplink", undefined]);
  expect(answer.ports.map((p) => p.duplex)).toEqual(["full", undefined, undefined]);
  expect(answer.ports[0]).toMatchObject({ bitsPerSecond: 1e9, admin: "up", tagged: [30], attached: [{ device: { id: "", name: "" }, mac: "00:00:5e:00:53:01", current: true, lastSeen: at }], attachedCount: 9, spanningTree: { state: "blocking", since: at, rootPort: false } });
  expect(answer.ports[1]!.leadsTo).toEqual({ id: "x", name: "sw-2" });
  expect(answer.ports[0]).toMatchObject({ errors: { count: 1240, damaged: 1100 }, power: { state: "delivering", class: 0, milliwatts: 6200 } });
  expect([answer.ports[2]!.errors, answer.ports[2]!.power]).toEqual([undefined, undefined]);
  expect(answer.powerUnits).toEqual([{ unit: 2, used: 210, capacity: 740 }]);
  expect(answer.ports[1]!.spanningTree).toEqual({ state: "forwarding", since: at, rootPort: true });
  expect(answer.ports[2]!.spanningTree).toBeUndefined();
});

test("addresses that wait for a router", () => {
  const router = { id: "d", name: "gw" };
  const from = create(ListWaitingAddressesResponseSchema, {
    total: 3,
    ranges: [{ range: { id: "r", name: "10.0.0.0/24" }, count: 3, routers: [router] }],
    routers: [{ router, infrastructureDeviceId: "i", count: 3 }],
    addresses: [{ ip: "10.0.0.5", addressSpace: { id: "a", name: "main" }, since: when, until: when, routers: [router] }],
  });
  expect(waiting(from)).toEqual({
    total: 3,
    ranges: [{ id: "r", count: 3, routers: [router] }],
    routers: [{ router, switchId: "i", count: 3, lastRead: undefined }],
    addresses: [{ ip: "10.0.0.5", space: { id: "a", name: "main" }, since: at, lastAnswered: undefined, until: at, routers: [router] }],
  });
});

test("who's connected through an access point", () => {
  const from = create(ListConnectedResponseSchema, {
    places: [{ port, readAt: when, otherAccessPoints: [{ id: "b", name: "ap-barn" }] }],
    now: [{ device: { id: "p", name: "phone" }, about: { type: "phone", maker: "Meridian", makerProbable: true, person: "sam" }, mac: "02:00:5e:00:53:01", vlan: 50, vlanName: "guests", port, onRadio: true, wifiNames: ["Guests"], since: when, lastSeenAt: when }], nowCount: 7,
    lately: [{ device: { id: "t", name: "tablet" }, port, since: when, lastSeenAt: when, nowOn: port, nowBehind: { device: { id: "e", name: "ap-east" }, accessPoint: true } }], latelyCount: 1,
  });
  const read = connected(from);
  expect(read).toMatchObject({
    places: [{ at: port, read: at, own: false, others: [{ id: "b", name: "ap-barn" }] }],
    now: [{ device: { id: "p", name: "phone" }, about: { type: "phone", maker: "Meridian", makerProbable: true, person: "sam" }, vlan: 50, vlanName: "guests", at: port, onRadio: true, wifiNames: ["Guests"], since: at, lastSeen: at }], nowCount: 7,
    lately: [{ device: { id: "t", name: "tablet" }, vlan: undefined, nowAt: port, nowBehind: { device: { id: "e", name: "ap-east" }, accessPoint: true } }], latelyCount: 1,
  });
  expect(read.now[0]!.nowAt).toBeUndefined();
  expect(read.lately[0]!.about).toBeUndefined();
});
