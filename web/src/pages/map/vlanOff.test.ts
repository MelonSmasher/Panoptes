import { expect, test } from "vitest";
import type { SwitchPort } from "../search/data/network";
import type { Pulled, VlanOff } from "./data/types";
import { findVlans, headlineOff, lineOff, notKnownOff, rowsOff, vlansThere, type OffRow, type Where } from "./vlanOff";
import { device, group, machine, noOff, nothing, server, states } from "./vlanOff.states";

const words = (r: OffRow) => [r.name, r.at ? `${r.at.port} of ${r.at.on}` : "", r.what, r.inVlan];
const point = (name: string) => machine(name, { kind: "access_point", read: false });
const router = (name: string, defaultRoute = false) => ({ machine: machine(name, { kind: "router" }), defaultRoute });
const main = { id: "main", name: "Main" };
const [south, harbor] = [{ id: "south", name: "South" }, { id: "harbor", name: "Harbor" }];

const cases: [what: string, where: Where, of: Partial<Pulled>, off: Partial<VlanOff>, headline: string, line?: string][] = [
  ["the servers' VLAN", "all", states.server, states.server.off, "dc-01, dhcp-1 and 35 other devices would be cut off, and 12 would lose VLAN 20"],
  ["the management VLAN", "all", states.management, states.management.off, "38 switches and 96 access points would lose their management address", "At Main and South."],
  ["a link between two routers", "all", states.link, states.link.off, "core-north and core-south would lose this link", "core-south's default route goes through it."],
  ["a trunk", "port", states.trunk, states.trunk.off, "9 devices would be cut off, and 2 would lose VLAN 20", "Port 1:24 of sw-annex-04 has it too, but spanning tree blocks it."],
  ["an access point's port", "port", states.point, states.point.off, "ap-annex-03 would lose VLAN 30, which Wi-Fi Guests uses"],
  ["clients", "all", { devices: 186 }, { sites: [main] }, "186 devices would be cut off"],
  ["one of each", "all", { devices: 1 }, { loseRestUnknown: 1, mayLose: 1 }, "1 device would be cut off, 1 would lose VLAN 20, and 1 more may"],
  ["some that are only maybe in it", "all", { devices: 186 }, { mayLose: 40 }, "186 devices would be cut off, and 40 more may be"],
  ["nobody for sure", "port", {}, { mayLose: 2140 }, "2,140 devices may lose VLAN 20"],
  ["those that keep another network, and maybe more", "all", {}, { lose: 3, mayLose: 2 }, "3 devices would lose VLAN 20, and 2 more may"],
  ["a switch that doesn't say who's on it", "all", { devices: 37, atLeast: true }, { servers: [server("dc-01", "", "", {}, [], true)] }, "dc-01 and at least 36 other devices would be cut off"],
  ["the same without a name", "all", { devices: 5, atLeast: true }, { lose: 2 }, "At least 5 devices would be cut off, and 2 would lose VLAN 20"],
  ["a server that keeps another network", "all", { devices: 4 }, { lose: 3, servers: [server("dc-01", "", "", { fate: "loses" }, [], true)] }, "4 devices would be cut off, and dc-01 and 2 others would lose VLAN 20"],
  ["only a server", "port", { devices: 1 }, { servers: [server("dc-01", "", "", {}, [], true)] }, "dc-01 would be cut off"],
  ["a server that nobody is known to need isn't in the headline", "all", { devices: 2 }, { servers: [server("web-1", "", "", { services: ["web"] })] }, "2 devices would be cut off"],
  ["devices and a link", "all", { devices: 2 }, { routers: [router("a"), router("b"), router("c"), router("d")] }, "2 devices would be cut off, and a, b and 2 more would lose this link"],
  ["devices and their switches", "port", { devices: 2 }, { managed: { switches: 1, accessPoints: 0, list: [machine("sw-a")] } }, "2 devices would be cut off, and sw-a would lose its management address"],
  ["two switches", "all", {}, { managed: { switches: 2, accessPoints: 0, list: [machine("sw-a"), machine("sw-b")] } }, "sw-a and sw-b would lose their management address"],
  ["one router alone is no link", "all", {}, { routers: [router("a")], nobody: "seen" }, "Nobody is seen in VLAN 20 now"],
  ["many access points and names", "port", {}, { wifi: ["Guests", "Staff"].map((name) => ({ name, on: { switches: 0, accessPoints: 3, list: [point("ap-1"), point("ap-2"), point("ap-3")] } })) }, "3 access points would lose VLAN 20, which Wi-Fi Guests and Staff use"],
  ["an eye alone", "port", { eyes: [{ name: "eye-north", unknown: false, networks: [], switches: [] }] }, { nobody: "seen" }, "eye-north would be cut off"],
  ["an eye that only hears it", "all", { eyes: [{ name: "eye-north", unknown: false, networks: [], switches: [], onlyHears: true }] }, { nobody: "seen" }, "Nobody is seen in VLAN 20 now"],
  ["another way for sure", "port", { ways: [{ name: "core-south", port: "1:3", to: "sw-b", workedOut: false }] }, { nobody: "proven" }, "Nobody would lose VLAN 20", "The other way is port 1:3 of core-south."],
  ["another way that nobody can say anything of", "port", { ways: [{ name: "core-south", port: "1:3", to: "sw-b", workedOut: false, stpUnknown: true }] }, { mayLose: 9 }, "9 devices may lose VLAN 20", "There may be another way: port 1:3 of core-south."],
  ["another cable without the VLAN", "port", { devices: 2, missingVlans: [{ name: "sw-b", port: "Te1/2", vlan: 20 }] }, {}, "2 devices would be cut off", "Port Te1/2 of sw-b would be another way, but VLAN 20 isn't on it."],
  ["nobody on the port", "port", {}, { nobody: "seen", untagged: true }, "Nobody is seen in VLAN 20 on this port", "VLAN 20 is untagged on this port."],
  ["nobody can say", "all", {}, { nobody: "unknown" }, "It isn't known who's in VLAN 20"],
  ["nobody can say, on a port", "port", {}, { nobody: "unknown" }, "It isn't known who would lose VLAN 20"],
  ["two parts", "port", {}, { twoParts: true }, "VLAN 20 would be in two parts"],
  ["a port that's down", "port", { down: true }, { nobody: "seen" }, "Nothing goes through it now", "It's down or switched off."],
  ["the site that was asked about, and another", "all", { devices: 2 }, { sites: [main, south] }, "2 devices would be cut off", "Also at South."],
  ["other parts, whose choice says where", "all", { devices: 2 }, { sites: [main, south], otherParts: [{ switch: { id: "x", name: "sw-x" }, sites: [harbor], devices: 3 }] }, "2 devices would be cut off"],
  ["hostile names", "all", {}, { managed: { switches: 1, accessPoints: 0, list: [machine("sw\u202ex")] }, sites: [main, { id: "s", name: "S\u202eh" }] }, "sw\\u202ex would lose its management address", "Also at S\\u202eh."],
];

test.each(cases)("%s", (what, where, of, more, headline, line) => {
  const off = { ...noOff, ...more };
  const p = { ...nothing, ...of, off };
  expect(headlineOff(p, off, where)).toBe(headline);
  expect(lineOff(p, off, where, what === "the management VLAN" ? undefined : "main")).toBe(line);
});

test("the table has those that others need first, then what hangs on it, then everybody else", () => {
  expect(rowsOff(states.server, states.server.off, "all").map(words)).toEqual([
    ["dc-01", "1:3 of sw-server-01", "Directory, one of the DNS servers handed out in 14 other networks", "10.20.0.10"],
    ["dhcp-1", "1:7 of sw-server-01", "The only known DHCP server for 14 other networks", "10.20.0.12"],
    ["nps-01", "2:3 of sw-server-02", "640 devices signed in through it in 7 days", "10.20.0.14"],
    ["files-01", "1:12 of sw-server-01", "Files", "10.20.0.31, keeps VLAN 99"],
    ["db-01", "1:14 of sw-server-01", "Database", "10.20.0.40, keeps VLAN 60"],
    ["intranet-01", "2:9 of sw-server-02", "Web", "10.20.0.52"],
    ["core-north", "", "Gateway of 10.20.0.0/22", "10.20.0.1"],
    ["sw-server-01", "", "24 devices: 22 computers, 2 storage devices", "8 keep another VLAN"],
    ["sw-server-02", "", "15 devices: 14 computers, 1 other", "2 keep another VLAN"],
    ["sw-south-01", "", "4 devices: 3 computers, 1 camera", ""],
  ]);
  const [, dhcp] = rowsOff(states.server, states.server.off, "all");
  expect(dhcp!.needs).toEqual([
    { says: "Gives out addresses in 14 other networks", more: 10, networks: [["10.30.0.0/22", 412], ["10.40.0.0/22", 388], ["10.31.0.0/23", 240], ["10.50.0.0/24", 97]].map(([cidr, n]) => ({ cidr, says: `${n} addresses given out` })) },
    { says: "The only DNS server handed out in 1 other network", more: 0, networks: [{ cidr: "10.50.0.0/24", says: "" }] },
  ]);
  // A row that opened to its own words again would be a waste of a press.
  expect(rowsOff(states.server, states.server.off, "all")[2]!.needs).toEqual([]);
  expect(notKnownOff(states.server, states.server.off)).toEqual(["VLAN 20 may go on to sw-far.", "Where dhcp-02 is isn't known."]);
});

test("the table of a management VLAN has its machines by kind", () => {
  const rows = rowsOff(states.management, states.management.off, "all");
  expect(rows.map(words)).toEqual([
    ["38 switches", "", "Lose their management address", ""],
    ["96 access points", "", "Their Wi-Fi may stop", ""],
    ["core-north", "", "Gateway of 10.99.0.0/22", "10.99.0.1"],
    ["eye-north", "", "Eye, cut off: it reads 48 switches", ""],
  ]);
  expect(rows[0]!.critical).toBe(2);
  expect(rows[0]!.inside.slice(0, 2).map(words)).toEqual([["core-south", "", "Switch", "10.99.0.2"], ["sw-server-01", "", "Switch", "10.99.0.21"]]);
});

test("on a port, each device says how the port has it, and what it keeps", () => {
  expect(rowsOff(states.point, states.point.off, "port").map(words)).toEqual([["ap-annex-03", "1:43 of sw-annex-04", "Access point, nobody seen on it", "Tagged, keeps VLAN 40 and 99"]]);
  const [annex] = rowsOff(states.trunk, states.trunk.off, "port");
  expect(words(annex!)).toEqual(["sw-annex-04", "", "11 devices: 5 computers, 4 desk phones, 2 cameras", "2 keep another VLAN"]);
  expect(annex!.inside.map((d) => d.inVlan)).toEqual([...Array(4).fill("Untagged"), "Tagged, keeps VLAN 10 and 99", "Untagged", "Tagged, keeps VLAN 60", ...Array(4).fill("Tagged")]);
});

test("every kind of need, and every other line of the table", () => {
  const needs = (from: "scopes" | "heard" | "sign_ins" | "dns", more: object = {}) => [{ from, probably: false, number: 8, networks: [], ...more }];
  const off: VlanOff = {
    ...noOff,
    servers: [
      server("a", "", "", { services: ["files", "dhcp"] }, needs("scopes", { shared: "one_of_two" })), server("b", "", "", {}, needs("scopes", { shared: "both_lost" })), server("c", "", "", {}, needs("scopes", { shared: "partner_unknown" })),
      server("d", "", "", {}, needs("heard", { probably: true })), server("e", "", "", {}, needs("sign_ins", { probably: true, networks: [{ cidr: "192.0.2.0/24", number: 1 }] })), server("f", "", "", { fate: "rest_unknown", address: "192.0.2.6" }, [], true), server("g", "", "", { fate: "may" }, [], true),
      server("h", "", "", {}, needs("dns", { shared: "both_lost" })), server("i", "", "", {}, needs("dns", { number: 0 })), server("j", "", "", {}, [...needs("scopes", { shared: "only_one", number: 2 }), ...needs("scopes", { shared: "one_of_two" })]),
    ],
    routers: [router("core-1"), router("core-2")], wifi: [{ name: "Guests", on: { switches: 0, accessPoints: 22, list: [point("ap-1")] } }], scopes: [{ network: "192.0.2.0/24", givenOut: 214 }],
    quietPorts: { ports: 14, list: [{ switch: { id: "s", name: "sw-a" }, port: "7", device: { id: "h", name: "vm-host" }, type: "general purpose" }] }, managed: { switches: 1, accessPoints: 0, list: [machine("sw-a", { critical: true, address: "192.0.2.9" })] },
  };
  const eye = { name: "eye-1", unknown: false, networks: [], switches: [], onlyHears: true };
  const p: Pulled = { ...nothing, off, eyes: [eye, { ...eye, name: "eye-2", onlyOne: true }, { ...eye, name: "eye-3", unknown: true }], groups: [group("sw-b", 3, [["printer", 3]], { may: true }), { ...group("", 1, [["printer", 1]]), list: [device("p", "", "printer", {}, true)], more: 0 }] };
  const rows = rowsOff(p, off, "all");
  expect(rows.map((r) => [r.name, r.what])).toEqual([
    ["a", "Files, one of two DHCP servers for 8 other networks"],
    ["b", "Both DHCP servers for 8 other networks"],
    ["c", "DHCP server for 8 other networks, and where its partner is isn't known"],
    ["d", "Probably gives out addresses in 8 networks that an eye hears"],
    ["e", "Probably 8 devices signed in through it in 7 days"],
    ["f", "Computer"],
    ["g", "Computer"],
    ["h", "Handed out as a DNS server in 8 other networks, and no other is left there"],
    ["i", "Handed out as a DNS server"],
    ["j", "The only known DHCP server for 2 other networks"],
    ["core-1", "Router"],
    ["core-2", "Router"],
    ["sw-a", "Switch, loses its management address"],
    ["Wi-Fi Guests", "Leads into it on 22 access points"],
    ["eye-1", "Eye, wouldn't hear it"],
    ["eye-2", "Eye, the only one that hears it"],
    ["192.0.2.0/24", "214 addresses given out"],
    ["14 more ports", "Nobody seen in it"],
    ["On no known port", "Printer"],
    ["sw-b", "3 devices: 3 printers"],
  ]);
  // One server can be the only one for some networks, and one of two for others.
  expect(rows.find((r) => r.name === "j")!.needs.map((n) => n.says)).toEqual(["The only known DHCP server for 2 other networks", "One of two DHCP servers for 8 other networks"]);
  expect(rows.filter((r) => r.may).map((r) => r.name)).toEqual(["g", "sw-b"]);
  expect(rows.find((r) => r.name === "f")!.inVlan).toBe("192.0.2.6, what else it has isn't known");
  expect(rows.find((r) => r.name === "Wi-Fi Guests")!.more).toBe(21);
});

test("what isn't known is said once each", () => {
  const p: Pulled = { ...nothing, quiet: 1, goesBy: [machine("sw-x", { read: false })], unknown: [{ reason: "no_place", network: "", devices: 3 }, { reason: "no_place", network: "", devices: 1 }] };
  expect(notKnownOff(p, noOff)).toEqual(["sw-x doesn't say who's on it.", "4 devices have an address in it, and it isn't known where they're plugged in.", "1 of them hasn't said anything lately, and is where it was last heard."]);
  expect(notKnownOff(nothing, noOff)).toEqual([]);
});

test("the VLANs of a cable come from both ends, the untagged one and those with somebody in them first", () => {
  const port = (more: Partial<SwitchPort>) => ({ tagged: [], untagged: [], attached: [], attachedCount: 0, role: "uplink", ...more }) as unknown as SwitchPort;
  const names = [{ id: 10, name: "clients", addresses: [] }, { id: 99, name: "VLAN0099", addresses: [] }]; // a name that only says the number again is none
  expect(vlansThere([{ port: port({ tagged: [30, 10], pvid: 99 }), names, heard: [{ id: 30, name: "", devices: 4, query: "" }] }, { port: port({ tagged: [30, 60] }), names: [{ id: 30, name: "guests", addresses: [] }] }])).toEqual([
    { id: 99, name: "", untagged: true, devices: undefined },
    { id: 30, name: "guests", untagged: false, devices: 4 },
    { id: 10, name: "clients", untagged: false, devices: undefined }, // behind an uplink, nobody can say
    { id: 60, name: "", untagged: false, devices: undefined },
  ]);
  const attached = [{ device: { id: "a", name: "a" }, mac: "02:00:5e:00:53:01", vlan: 20, current: true, lastSeen: new Date() }];
  // Whoever is heard in a VLAN is in it, also if the port doesn't list that.
  expect(vlansThere([{ port: port({ role: "edge", untagged: [10], attached, attachedCount: 1 }) }]).map((v) => [v.id, v.devices])).toEqual([[10, 0], [20, 1]]);
  expect(vlansThere([{ port: port({ role: "edge", untagged: [10], attached, attachedCount: 300 }) }]).map((v) => [v.id, v.devices])).toEqual([[10, undefined], [20, undefined]]);
  expect(vlansThere([{}])).toEqual([]);
});

test("a number finds the VLAN itself first, and a word finds it by name", () => {
  const all = [[1020, "servers-old"], [2001, ""], [200, "lab-a"], [20, "servers"], [30, "guests"]].map(([id, name]) => ({ id: id as number, name: name as string, untagged: false }));
  expect(findVlans(all, "20").map((v) => v.id)).toEqual([20, 2001, 200, 1020]);
  expect(findVlans(all, " Serv").map((v) => v.id)).toEqual([1020, 20]);
  expect(findVlans(all, "nobody")).toEqual([]);
});
