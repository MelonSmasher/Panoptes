import { expect, test } from "vitest";
import type { Pulled, PulledDevice, PulledGroup, PulledMachine } from "./data/types";
import { headline, lines, notKnown, rowsOf, vlanWords, whatTheyAre } from "./pulled";

const nothing: Pulled = {
  devices: 0, atLeast: false, critical: 0, groups: [], gateways: [], behind: [], anotherWay: 0, maybeAnotherWay: 0, ways: [], missingVlans: [], anotherGateway: 0, apart: [],
  vlansUnknown: 0, quiet: 0, onlyRouterKnows: 0, goesBy: [], alsoOnAnotherSwitch: 0, alsoElsewhere: 0, stillHasRouter: 0, unknown: [], eyes: [], stack: 0, down: false,
};
const gateway = { name: "gw-office", address: "192.0.2.1", node: "gw", port: "", networks: ["192.0.2.0/24"], lostBy: 0, onlyFor: [], virtual: false, onlySaysSo: false, measured: true, guessedFor: [], pulled: false };
const machine: PulledMachine = { node: "x", name: "sw-annex", kind: "switch", read: true, stale: false, devices: 0, picked: false, critical: false, device: "dev_x", port: "", on: "", onDevice: "", vlans: [] };
const point = (n: number, more: Partial<PulledMachine> = {}): PulledMachine => ({ ...machine, node: `ap${n}`, name: `ap-${n}`, kind: "access_point", read: false, device: `dev_ap${n}`, port: `1:4${n}`, on: "sw-annex", onDevice: "dev_x", vlans: [30], ...more });
const device = (name: string, more: Partial<PulledDevice> = {}): PulledDevice => ({ device: { id: name, name }, critical: false, known: false, port: "1:3", type: "printer", vlans: [10], ...more });
const group = (list: PulledDevice[], more: Partial<PulledGroup> = {}): PulledGroup => ({ node: "x", name: "sw-annex", through: "", devices: list.length, list, more: 0, query: "", ports: ["1:3"], kinds: [{ type: "printer", devices: list.length }], vlans: [10], device: "dev_x", throughNode: "", portsOf: "dev_x", may: false, ...more });
const way = { name: "sw-b", port: "Te1/2", to: "sw-c", workedOut: false };
const far = { wayUnknown: true, notRead: "sw-far" };
const long = new Date(Date.now() - 3 * 86_400_000 - 60_000);

const cases: [what: string, of: Partial<Pulled>, headline: string, lines?: string[], closed?: string[]][] = [
  ["the owner's case", { devices: 9, behind: [machine, point(1), point(2), point(3)], unknown: [{ reason: "no_place", network: "", devices: 41 }] },
    "sw-annex, 9 devices and 3 access points would be cut off", [], ["41 devices aren't counted", "They have an address, and it isn't known where they're plugged in. They could be behind this."]],
  ["a core", { devices: 1204, behind: [{ ...machine, picked: true }, ...[1, 2, 3].map((n) => ({ ...machine, name: `sw-${n}` })), point(1)], gateways: [{ ...gateway, pulled: true, onlyFor: ["1", "2", "3", "4"] }] },
    "1,204 devices, 1 access point and 3 switches would be cut off", ["gw-office is the only gateway of 4 networks."]],
  ["two switches", { devices: 1, behind: [machine, { ...machine, name: "sw-b" }] }, "sw-annex, sw-b and 1 device would be cut off"],
  ["an access point that's the only one", { devices: 26, atLeast: true, behind: [point(1)] }, "ap-1 and at least 26 devices would be cut off"],
  ["one without a name", { devices: 2, behind: [point(1, { name: "" })] }, "2 devices and 1 access point would be cut off"],
  ["a switch without a device", { behind: [machine] }, "sw-annex would be cut off"],
  ["a switch that doesn't say who's on it", { devices: 12, atLeast: true, behind: [{ ...machine, read: false }] }, "sw-annex and at least 12 devices would be cut off"],
  ["only devices", { devices: 1, atLeast: true, quiet: 1, onlyRouterKnows: 3 }, "At least 1 device would be cut off", [],
    ["What isn't known", "3 devices were on it before, and only a router still has their addresses.", "1 of them hasn't said anything lately, and is where it was last heard."]],
  ["an eye keeps its other connection", { eyes: [{ name: "eye-annex", unknown: false, onlyHears: true, networks: ["198.51.100.0/24"], switches: [] }] },
    "A network would lose coverage", ["eye-annex would stay connected, but no eye would hear 198.51.100.0/24."]],
  ["only an eye", { eyes: [{ name: "eye-annex", unknown: false, networks: [], switches: [] }] }, "eye-annex would be cut off"],
  ["nobody", { gateways: [{ ...gateway, guessedFor: ["192.0.2.0/24"] }], alsoElsewhere: 3, stillHasRouter: 2, alsoOnAnotherSwitch: 1 }, "Nobody would be cut off"],
  ["another way", { anotherWay: 2140, ways: [way], vlansUnknown: 2140 }, "Nobody would be cut off", ["The other way is port Te1/2 of sw-b, to sw-c."],
    ["What isn't known", "It isn't known whether every VLAN is on the other way."]],
  ["another way, held in reserve", { anotherWay: 6, ways: [{ ...way, stpBlocked: true }] }, "Nobody would be cut off", ["The other way is port Te1/2 of sw-b, to sw-c. Spanning tree holds it in reserve."]],
  ["another way that spanning tree says nothing about", { anotherWay: 6, ways: [{ ...way, stpUnknown: true }] }, "Nobody would be cut off", ["The other way is port Te1/2 of sw-b, to sw-c."],
    ["What isn't known", "Whether spanning tree has the other way open isn't known."]],
  ["a way that's only worked out", { maybeAnotherWay: 6, ways: [{ ...way, workedOut: true }] }, "Nobody would be cut off", ["There may be another way: port Te1/2 of sw-b, to sw-c."]],
  ["another way for the others", { devices: 4, anotherWay: 5, ways: [way], missingVlans: [{ name: "sw-b", port: "Te1/2", vlan: 20 }, { name: "sw-b", port: "Te1/2", vlan: 30 }] }, "4 devices would be cut off",
    ["For 5 other devices, there's another way: port Te1/2 of sw-b, to sw-c.", "Te1/2 of sw-b would be another way, but VLAN 20 and 30 aren't on it."]],
  ["a switch that nobody reads", { behind: [{ ...machine, name: "core-south", ...far }, { ...machine, name: "sw-gym", ...far }, { ...machine, name: "sw-hall", ...far }, point(1, far)], unknown: [{ reason: "between", network: "192.0.2.0/24", devices: 200, notRead: "sw-far" }, { reason: "between", network: "", devices: 12, notRead: "sw-far" }] },
    "212 devices, 1 access point and 3 switches may be cut off", ["The only other way leads through sw-far, which nobody reads."]],
  ["some for sure, and others maybe", { devices: 5, behind: [{ ...machine, ...far }], unknown: [{ reason: "between", network: "", devices: 6, notRead: "sw-far" }] },
    "5 devices would be cut off, and sw-annex and 6 devices may be", ["The only other way leads through sw-far, which nobody reads."]],
  ["whoever is in doubt for another reason", { unknown: [{ reason: "which_vlan", network: "", devices: 1 }, { reason: "behind_which", network: "", devices: 6 }, { reason: "other_switch", network: "", devices: 2 }] },
    "9 devices may be cut off", [], ["What isn't known", "6 devices are on a port with several switches behind it, and nobody knows behind which.", "1 device is in several VLANs, and nobody knows which one matters.", "2 devices are on two switches at once, and nobody knows the other one."]],
  ["two sites", { apart: [{ id: "n", name: "North" }, { id: "s", name: "South" }] }, "Nobody would be cut off", ["North and South wouldn't be connected any more."]],
  ["a place where nobody knows the gateway", { devices: 9, sideUnknown: true, behind: [machine, point(1)] }, "sw-annex, ap-1 and at least 9 devices would be cut off", ["It isn't known which side has the gateway."]],
  ["the same, with nobody on the smaller side", { sideUnknown: true }, "Nobody knows who would be cut off", ["It isn't known which side has the gateway."]],
  ["the same, with a switch that nobody is on", { sideUnknown: true, behind: [machine] }, "sw-annex would be cut off", ["It isn't known which side has the gateway."]],
  ["a picked switch that doesn't say who's on it", { atLeast: true, behind: [{ ...machine, read: false, picked: true }] }, "Nobody knows who would be cut off", ["sw-annex doesn't say who's on it."]],
  ["one that has stopped answering, with somebody known on it", { devices: 2, atLeast: true, behind: [{ ...machine, stale: true, lastSeen: long, picked: true }] }, "At least 2 devices would be cut off", ["sw-annex has stopped answering, and was last read 3 days ago."]],
  ["a port of one that has stopped answering", { atLeast: true, goesBy: [{ ...machine, stale: true }] }, "Nobody knows who would be cut off", ["sw-annex has stopped answering."]],
  ["whoever only a router still has", { atLeast: true, onlyRouterKnows: 1 }, "Nobody knows who would be cut off", [], ["What isn't known", "1 device was on it before, and only a router still has its address."]],
  ["devices whose only known way is blocked somewhere else", { unknown: [{ reason: "no_way", network: "", devices: 6 }] }, "6 devices may be cut off", [], ["What isn't known", "6 devices are only known to have a way that spanning tree blocks."]],
  ["another way that isn't one cable", { devices: 3, anotherWay: 4 }, "3 devices would be cut off", ["For 4 other devices, there's another way."]],
  ["an eye that nobody finds", { eyes: [{ name: "eye-lab", unknown: true, networks: [], switches: [] }] }, "Nobody would be cut off", [], ["What isn't known", "It isn't known whether eye-lab would be cut off."]],
  ["devices that can use another router", { unknown: [{ reason: "another_router", network: "192.0.2.0/24", devices: 9 }] }, "9 devices may be cut off", [], ["What isn't known", "9 devices are in a network with another router, and nobody knows whether they use it."]],
  ["another gateway", { anotherGateway: 1, gateways: [{ ...gateway, pulled: true, virtual: true }] }, "Nobody would be cut off", ["Several routers share an address of gw-office, so another one may take over.", "1 device loses one gateway, and still has another."]],
  ["one that says nothing about a port", { atLeast: true, goesBy: [{ ...machine, read: false }] }, "Nobody knows who would be cut off", ["sw-annex doesn't say who's on it."]],
  ["a blocked link", { stpBlocked: true, stpReadAt: new Date(Date.now() - 40 * 60_000) }, "Nobody would be cut off", ["Spanning tree blocked this link when it was last read, 40 minutes ago, so nothing goes through it."]],
  ["a blocked link that's the only known way", { stpBlocked: true, behind: [{ ...machine, wayUnknown: true }] }, "sw-annex may be cut off", ["Spanning tree blocks this link. Traffic can go through it by now."]],
  ["something that's down", { down: true }, "Nothing goes through it now", ["It's down or switched off."]],
  ["one cable of two", { lag: { cables: 2, up: 2, left: 1 } }, "Nobody would be cut off", ["It's one of 2 cables that work as one. 1 of them stays up."]],
  ["the last cable of two", { lag: { cables: 2, up: 1, left: 0 } }, "Nobody would be cut off", ["Of the 2 cables that work as one, this is the only one that's up."]],
  ["a stack, and more sites", { stack: 3, sitesRead: 5, devices: 2 }, "2 devices would be cut off", ["It's a stack of 3 switches, and this is about all of them."], ["What isn't known", "Only 5 sites were looked at."]],
  ["more than there's room for", { devices: 9, sitesRead: 5, quiet: 2, onlyRouterKnows: 3, unknown: [{ reason: "no_place", network: "", devices: 1 }, { reason: "which_vlan", network: "", devices: 4 }] },
    "9 devices would be cut off, and 4 devices may be", [], ["1 device isn't counted", "It has an address, and it isn't known where it's plugged in. It could be behind this.", "Only 5 sites were looked at.", "4 devices are in several VLANs, and nobody knows which one matters."]],
  ["a hostile name", { behind: [{ ...machine, name: "sw‮x" }] }, "sw\\u202ex would be cut off"],
];

test.each(cases)("%s", (_, of, says, first = [], closed) => {
  const pulled = { ...nothing, ...of };
  const open = notKnown(pulled);
  expect([headline(pulled), lines(pulled), open && [open.title, ...open.lines]]).toEqual([says, first, closed]);
});

const told = (of: Partial<Pulled>) => rowsOf({ ...nothing, ...of }).map(({ name, what, at, vlans, list, critical, may }) => [critical ? `${name}${critical === true ? "!" : ` (${critical})`}` : name, what, at ? `${at.port} of ${at.on}` : "", vlanWords(vlans), list.length, ...(may ? ["may"] : [])]);

test("the table has the switch with its devices, and the access points with their ports", () => {
  const list = [device("door", { critical: true }), device("desk", { type: "general purpose", vlans: [20] })];
  expect(told({ devices: 2, groups: [group(list, { kinds: [{ type: "printer", devices: 1 }, { type: "general purpose", devices: 1 }], vlans: [10, 20] })], behind: [point(1), { ...machine }, point(2, { devices: 1 })] })).toEqual([
    ["sw-annex (1)", "2 devices: 1 printer, 1 computer", "", "10, 20", 2],
    ["ap-1", "Access point, nobody seen on it", "1:41 of sw-annex", "30", 0],
    ["ap-2", "Access point, nobody seen on it", "1:42 of sw-annex", "30", 0],
  ]);
});

test("critical ones come first, then those with the most devices, then whatever only may be cut off", () => {
  const some = (n: number) => Array.from({ length: n }, (_, i) => device(`p${n}-${i}`));
  const of = (n: number, more: Partial<PulledGroup> = {}) => group(some(n), { node: `n${n}`, name: `sw-${n}`, ...more });
  const on = (n: number, more: Partial<PulledMachine> = {}) => ({ ...machine, node: `n${n}`, name: `sw-${n}`, ...more });
  expect(told({ groups: [of(2), of(3), of(1), of(5, { may: true })], behind: [on(5, far), on(2), on(3), on(1, { critical: true })] }).map(([name]) => name)).toEqual(["sw-1!", "sw-3", "sw-2", "sw-5"]);
});

test("what's on the picked switch itself, behind something that says nothing, and on an eye", () => {
  expect(told({ groups: [group([device("a")]), group([device("b"), device("c")], { through: "ap-9", throughNode: "ap9", device: "dev_ap9", kinds: [] })], behind: [{ ...machine, picked: true }], eyes: [{ name: "eye-annex", unknown: false, networks: ["192.0.2.0/24"], switches: ["sw-annex"] }] })).toEqual([
    ["ap-9", "2 devices", "1:3 of sw-annex", "10", 2],
    ["Plugged into sw-annex", "Printer", "1:3 of sw-annex", "10", 1],
    ["eye-annex", "Eye, nobody else hears 192.0.2.0/24, and it reads sw-annex", "", "", 0],
  ]);
  expect(told({ behind: [{ ...machine, read: false }, { ...machine, node: "y", name: "sw-old", stale: true, lastSeen: long }] })).toEqual([
    ["sw-annex", "Doesn't say who's on it", "", "", 0],
    ["sw-old", "Nobody on it, last answered 3 days ago", "", "", 0],
  ]);
});

test("a port that a row has isn't said again with each device, and one of the switch's own is", () => {
  const ports = (of: Partial<Pulled>) => rowsOf({ ...nothing, ...of }).map(({ at, list }) => [at?.port, ...list.map((d) => d.port)]);
  const behind = group([device("a"), device("b")], { through: "ap-1", throughNode: "ap1", device: "dev_ap1" });
  // Nobody has seen the access point on its port, so only its devices say where it is.
  expect(ports({ groups: [behind], behind: [point(1, { port: "", on: "", onDevice: "" })] })).toEqual([["1:3", "", ""]]);
  expect(ports({ groups: [behind], behind: [point(1, { port: "1:3", picked: true })] })).toEqual([["1:3", "", ""]]);
  // A switch that's read has its devices on its own ports, whatever the port that it's plugged into is called.
  expect(ports({ groups: [group([device("a")])], behind: [{ ...machine, port: "1:3", on: "sw-core", onDevice: "dev_core" }] })).toEqual([["1:3", "1:3"]]);
  expect(ports({ groups: [group([device("a")])], behind: [machine] })).toEqual([[undefined, "1:3"]]);
  expect(ports({ groups: [group([device("a"), device("b", { port: "1:4" })], { ports: ["1:3", "1:4"] })], behind: [{ ...machine, picked: true }] })).toEqual([[undefined, "1:3", "1:4"]]);
});

test("two access points with the same name each have their own", () => {
  const on = (n: number, count: number) => group(Array.from({ length: count }, (_, i) => device(`${n}-${i}`)), { through: "ap", throughNode: `ap${n}` });
  expect(told({ groups: [on(1, 2), on(2, 1)], behind: [point(1, { name: "ap" }), point(2, { name: "ap" })] }).map(([name, what]) => [name, what])).toEqual([["ap", "Access point, 2 devices: 2 printers"], ["ap", "Access point, printer"]]);
});

test("a switch can have some who are cut off and others who only may be", () => {
  expect(told({ groups: [group([device("a")]), group([device("b")], { may: true })], behind: [{ ...machine }] })).toEqual([["sw-annex", "Printer", "", "10", 1], ["sw-annex", "Printer", "", "10", 1, "may"]]);
});

test("says what devices are, and counts the rest", () => {
  const kinds = [{ type: "VoIP phone", devices: 52 }, { type: "general purpose", devices: 41 }, { type: "printer", devices: 9 }, { type: "webcam", devices: 4 }, { type: "", devices: 14 }];
  expect(whatTheyAre(120, kinds)).toBe("120 devices: 52 desk phones, 41 computers, 27 others");
  expect(whatTheyAre(102, kinds.slice(0, 3))).toBe("102 devices: 52 desk phones, 41 computers, 9 printers");
  expect(whatTheyAre(3, [{ type: "", devices: 3 }])).toBe("3 devices");
  expect(whatTheyAre(1, [{ type: "webcam", devices: 1 }])).toBe("Camera");
  expect(vlanWords([1, 2, 3, 4, 5, 6])).toBe("1, 2, 3 and 3 more");
});
