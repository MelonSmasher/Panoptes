import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { GearGroup, GearMark, GearState, InfrastructureService, InfrastructureState } from "../../../gen/panoptes/api/v1/infrastructure_pb";
import { SameDeviceService } from "../../../gen/panoptes/api/v1/same_device_pb";
import { switchesApi } from "./switches";
import type { SwitchSettings } from "./types";

const at = new Date("2026-03-01T12:00:00Z");
const settings: SwitchSettings = {
  name: "sw",
  address: "192.0.2.8",
  port: 1161,
  siteId: "s1",
  spaceId: "a1",
  eyeId: "e1",
  profile: "standard",
  vrfs: [{ name: "guest", spaceId: "a2", context: "ctx" }],
  topologyMinutes: 15,
  fdbMinutes: 5,
  neighborsMinutes: 0,
  carefulNeighbors: "never",
  ports: [{ name: "Gi1", treatAs: "uplink" }],
};

test("a switch arrives as it was sent, and its credentials only go there", async () => {
  const seen: unknown[] = [];
  const api = switchesApi(
    createRouterTransport(({ service }) => {
      service(InfrastructureService, {
        createInfrastructureDevice({ settings, access }) {
          seen.push(access?.kind);
          return { device: { infrastructureDeviceId: "i1", settings, access: { version: "v3", username: "u", authProtocol: "sha256", privProtocol: "aes128" }, state: InfrastructureState.WAITING } };
        },
        updateInfrastructureDevice({ settings, access }) {
          seen.push(access?.kind);
          return { device: { infrastructureDeviceId: "i1", settings, poller: { id: "e1", name: "eye" }, state: 99 as InfrastructureState } };
        },
      });
    }),
  );
  const made = await api.createSwitch(settings, { version: "v3", user: "u", auth: "sha256", authPassphrase: "one", priv: "aes128", privPassphrase: "two" });
  expect(made).toMatchObject({ id: "i1", settings, state: "waiting", access: { version: "v3", user: "u", auth: "sha256", priv: "aes128" } });
  expect(await api.updateSwitch("i1", settings)).toMatchObject({ poller: { id: "e1", name: "eye" }, access: undefined, state: "warning" });
  await api.updateSwitch("i1", settings, { version: "v2c", community: "c", byVrf: { guest: "g" } });
  expect(seen).toMatchObject([
    { case: "user", value: { name: "u", authProtocol: "sha256", authPassphrase: "one", privProtocol: "aes128", privPassphrase: "two" } },
    { case: undefined },
    { case: "community", value: { community: "c", byVrf: { guest: "g" } } },
  ].map((kind) => (kind.case ? kind : undefined)));
});

test("logins, and switches that could share one", async () => {
  const seen: unknown[] = [];
  const access = { version: "v3", username: "u", authProtocol: "sha1", privProtocol: "aes128" };
  const sw = { infrastructureDeviceId: "i1", name: "sw", address: "192.0.2.8", network: "192.0.2.0/24", poller: { id: "e1", name: "eye" } };
  const login = { loginId: "l1", name: "Office", access, devices: [sw], warnings: ["w"] };
  const api = switchesApi(
    createRouterTransport(({ service }) => {
      service(InfrastructureService, {
        listSnmpLogins: () => ({ logins: [login], same: [{ devices: [sw, { infrastructureDeviceId: "i2", name: "other", address: "192.0.2.9" }], access }, { devices: [sw], access, login: { id: "l1", name: "Office" } }] }),
        updateSnmpLogin: ({ access }) => (seen.push(access?.kind.case), { login }),
        putSnmpLoginsTogether: ({ infrastructureDeviceIds, into }) => (seen.push([infrastructureDeviceIds, into.case, into.value]), { login }),
        createInfrastructureDevice: ({ settings, access }) => (seen.push(access?.kind), { device: { infrastructureDeviceId: "i1", settings, access: { ...login.access, login: { id: "l1", name: "Office" } } } }),
      });
    }),
  );
  const shown = { version: "v3", user: "u", auth: "sha1", priv: "aes128" };
  const one = { id: "i1", name: "sw", address: "192.0.2.8", network: "192.0.2.0/24", eye: { id: "e1", name: "eye" } };
  const { all, same } = await api.logins();
  expect(all).toEqual([{ id: "l1", name: "Office", access: shown, warnings: ["w"], switches: [one] }]);
  expect(same).toEqual([
    { switches: [one, { id: "i2", name: "other", address: "192.0.2.9", network: "", eye: undefined }], access: shown, login: undefined },
    { switches: [one], access: shown, login: { id: "l1", name: "Office" } },
  ]);
  await api.updateLogin("l1", "Office");
  await api.shareLogin(["i1", "i2"], { name: "New" });
  await api.shareLogin(["i1"], { loginId: "l1" });
  expect((await api.createSwitch(settings, { version: "login", id: "l1" })).access).toEqual({ ...shown, login: { id: "l1", name: "Office" } });
  expect(seen).toEqual([undefined, [["i1", "i2"], "name", "New"], [["i1"], "loginId", "l1"], { case: "loginId", value: "l1" }]);
});

test("a test, and suggestions", async () => {
  const api = switchesApi(
    createRouterTransport(({ service }) => {
      service(InfrastructureService, {
        testInfrastructureDevice: ({ infrastructureDeviceId }) =>
          infrastructureDeviceId === "bad"
            ? { problem: { kind: "no_answer", message: "nothing" } }
            : { system: { name: "sw", description: "d" }, profile: "standard", checks: [{ method: "snmp_fdb", state: "ok" }, { method: "snmp_cdp", state: "new" }] },
        listInfrastructureSuggestions: () => ({
          suggestions: [{ suggestionId: "x", name: "sw", capabilities: ["bridge"], addresses: ["192.0.2.9"], heard: [{ eye: { id: "e1", name: "eye" }, port: "eth0", protocol: "lldp" }], lastSeen: timestampFromDate(at) }],
          dismissed: [{ suggestionId: "y" }],
        }),
      });
    }),
  );
  expect((await api.testSwitch("bad")).problem).toBe("nothing");
  expect(await api.testSwitch("i1")).toMatchObject({ problem: undefined, name: "sw", checks: [{ method: "snmp_fdb", state: "ok" }, { method: "snmp_cdp", state: "failed" }] });
  const { open, dismissed } = await api.suggestions();
  expect(open).toMatchObject([{ id: "x", settings: { port: 161, profile: "auto" }, heard: [{ by: { id: "e1", name: "eye" }, port: "eth0", protocol: "lldp" }], lastSeen: at }]);
  expect(dismissed.map((s) => s.id)).toEqual(["y"]);
});

test("two switches come back in the order that they were asked for, whichever stays", async () => {
  const at = timestampFromDate(new Date("2026-03-01T12:00:00Z"));
  const api = switchesApi(
    createRouterTransport(({ service }) => {
      service(SameDeviceService, {
        previewMerge: ({ deviceId, otherDeviceId }) => ({
          device: { device: { id: otherDeviceId, name: "old" }, macAddresses: [{ mac: "m", vendor: "V" }], firstSeenAt: at },
          other: { device: { id: deviceId, name: "new" } },
          merged: { device: { id: otherDeviceId, name: "old" } },
          swapped: true,
          bothAtOnce: true,
        }),
      });
      service(InfrastructureService, {
        listInfrastructureDevices: ({ outOfService }) => ({ devices: outOfService ? [{ infrastructureDeviceId: "i", outOfServiceAt: at }] : [] }),
      });
    }),
  );
  expect(await api.compareSwitches("new", "old")).toEqual({
    one: { deviceId: "new", macs: [], firstSeen: undefined, lastSeen: undefined },
    other: { deviceId: "old", macs: [{ mac: "m", vendor: "V" }], firstSeen: new Date("2026-03-01T12:00:00Z"), lastSeen: undefined },
    name: "old",
    atOnce: true,
  });
  expect((await api.outOfService()).map((s) => [s.id, s.outSince])).toEqual([["i", new Date("2026-03-01T12:00:00Z")]]);
  expect(await api.switches()).toEqual([]);
});

test("whether gear is read is what the server says, and one that says nothing doesn't", async () => {
  const says = (answer: object) => switchesApi(createRouterTransport(({ service }) => service(InfrastructureService, { listManagementNetworks: () => answer }))).readsGear();
  expect([await says({ readsGear: true }), await says({})]).toEqual([true, false]);
});

test("the press sends what was chosen, and reads what the server says about each", async () => {
  const at = new Date("2026-03-01T12:00:00Z");
  const seen: unknown[] = [];
  const gear = { ipAddresses: ["192.0.2.9"], name: "sw", key: "k", group: GearGroup.MAYBE, marks: [GearMark.EDP, GearMark.MAC_MAKER, 99 as GearMark], state: GearState.UNREACHABLE, why: "w", help: "h", maker: "M", triedBy: { id: "e", name: "eye" }, triedAt: timestampFromDate(at), looksLike: { id: "d", name: "other" }, bothAnswer: true, handOverKey: "hk", handOverProblem: "hp" };
  const api = switchesApi(
    createRouterTransport(({ service }) => {
      service(InfrastructureService, {
        listGear: () => ({ gear: [gear, { ipAddresses: ["192.0.2.10"], state: 99 as GearState }, { ipAddresses: ["192.0.2.11"], state: GearState.KNOWN }], canRead: true, networkRevision: "r", goesOn: { logins: [{ id: "l", name: "L" }] }, paused: [{ login: { id: "l", name: "L" }, until: timestampFromDate(at), refusedBy: 5 }], shortLogins: [{ id: "l", name: "L" }] }),
        readGear({ managementNetworkId, networkRevision, choices, tryAgainLoginIds, shortPassphrasesAccepted, handOverKeys }) {
          seen.push([managementNetworkId, networkRevision, choices.map((c) => [c.key, c.read]), tryAgainLoginIds, shortPassphrasesAccepted, handOverKeys]);
          return { reading: 1, changed: [gear] };
        },
      });
    }),
  );
  const list = await api.gear("m");
  expect(list).toMatchObject({ canRead: true, revision: "r", goesOn: { since: undefined, logins: [{ id: "l", name: "L" }], eyes: [] }, paused: [{ until: at, refusedBy: 5 }], shortLogins: [{ id: "l", name: "L" }] });
  expect(list.all[0]).toMatchObject({ key: "k", group: "maybe", marks: ["edp", "mac_maker"], state: "unreachable", why: "w", help: "h", maker: "M", triedAt: at, nextTry: undefined, looksLike: { id: "d", name: "other" }, bothAnswer: true, handOverKey: "hk", handOverProblem: "hp" });
  expect(list.all[1]).toMatchObject({ key: "", group: undefined, state: "alone" });
  expect(list.all[2]!.state).toBe("known");
  const { reading, changed } = await api.readGear("m", "r", [{ key: "k", read: true }, { key: "x", read: false }], ["l"], true, ["hand"]);
  expect([reading, changed.map((g) => g.name)]).toEqual([1, ["sw"]]);
  expect(seen).toEqual([["m", "r", [["k", true], ["x", false]], ["l"], true, ["hand"]]]);
});

test("the press for SNMPv2c sends exactly what was shown, and what was left out", async () => {
  const seen: unknown[] = [];
  const v2c = { ipAddress: "192.0.2.9", mac: "m", logins: [{ id: "l", name: "L" }], eye: { id: "e", name: "eye" }, routed: true, answersV3: true };
  const api = switchesApi(
    createRouterTransport(({ service }) => {
      service(InfrastructureService, {
        listGear: () => ({ gear: [{ ipAddresses: ["192.0.2.9"], marks: [GearMark.IN_NETWORK], v2c }], seesLittle: "little" }),
        readGearOverV2C({ managementNetworkId, networkRevision, loginId, choices, leave }) {
          const said = (all: typeof choices) => all.map((c) => [c.ipAddress, c.mac, c.eyeId, c.routed]);
          seen.push([managementNetworkId, networkRevision, loginId, said(choices), said(leave)]);
          return { reading: 1, notRead: [{ ipAddress: "192.0.2.10", why: "w", help: "h" }] };
        },
      });
    }),
  );
  const list = await api.gear("m");
  expect(list.seesLittle).toBe("little");
  expect(list.all[0]).toMatchObject({ marks: ["in_network"], v2c: { address: "192.0.2.9", mac: "m", logins: [{ id: "l", name: "L" }], eye: { id: "e", name: "eye" }, routed: true, forAddress: false, answersV3: true, cannot: "", help: "" } });
  expect(await api.readGearOverV2c("m", "r", "l", [{ address: "192.0.2.9", mac: "m", eyeId: "e", routed: true }], [{ address: "192.0.2.11", mac: "", eyeId: "e", routed: false }])).toEqual({ reading: 1, notRead: [{ address: "192.0.2.10", why: "w", help: "h" }] });
  expect(seen).toEqual([["m", "r", "l", [["192.0.2.9", "m", "e", true]], [["192.0.2.11", "", "e", false]]]]);
});

test("the address warning survives both older message formats and a shortened report", async () => {
  const api = switchesApi(
    createRouterTransport(({ service }) => {
      service(InfrastructureService, {
        listInfrastructureDevices: () => ({
          devices: [
            { macMismatch: true, message: "Two devices are answering for this address at once." },
            { macMismatch: true, message: "the device's address belongs to another device now, or to two at once (00:00:5e" },
            { macMismatch: true, message: "the device's address belongs to another device now (00:00:5e" },
            { macMismatch: true, multipleAnswers: true, message: "Shortened." },
          ],
        }),
      });
    }),
  );
  expect((await api.switches()).map((s) => s.multipleAnswers)).toEqual([true, true, false, true]);
});
