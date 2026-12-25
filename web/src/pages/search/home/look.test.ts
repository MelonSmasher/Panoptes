import { expect, test } from "vitest";
import type { Event } from "../../monitor/data/types";
import { createSampleApi } from "../data/sample";
import type { RangeOccupancy } from "../data/occupancy";
import type { Device, Hit } from "../data/types";
import type { MonitorApi } from "../../monitor/data/types";
import { allEvents, itemsOf, toCheck, type Found } from "./look";

const now = Date.now();
const at = (hours: number) => new Date(now - hours * 3_600_000);
const event = (hours: number, type: string, more: Partial<Event> = {}): Event => ({ id: `${type} ${hours}`, type, at: at(hours), baseline: false, ...more });
const on = (id: string, name = id) => ({ device: { id, name } });
const nothing = { exploited: [], exploitedCount: 0, expired: [], events: [], devices: new Map<string, Device>(), ranges: [], offline: [] };

const [tank, bench] = await Promise.all(["dev_02", "dev_0e"].map((id) => createSampleApi().device(id)));
const benchSpace = bench!.bindings.find((b) => b.ip === "192.0.2.52")!.space;
const { hits } = await createSampleApi().search({ query: "", page: 1, pageSize: 5, facets: [] });
const named = (name: string) => ({ id: name, name });
const hit = (name: string): Hit => ({ ...hits[0]!, id: name, name });

const words = (some: Partial<Found>) => itemsOf({ ...nothing, ...some }).map((i) => `${i.urgent ? "!" : ""}${i.who}: ${i.what} > ${i.to}`);

test("nothing needs a look on a quiet day", () => {
  expect(itemsOf(nothing)).toEqual([]);
});

test("an exploited vulnerability comes first, by name for one device, and as a search for several", () => {
  const events = [event(9, "vuln.kev"), event(30, "vuln.kev")];
  expect(words({ exploited: [named("nas")], exploitedCount: 1, events })).toEqual(["!nas: Is likely affected by a vulnerability that's exploited elsewhere > /device/nas/vulnerabilities"]);
  expect(words({ exploited: [named("nas"), named("tv")], exploitedCount: 2 })[0]).toMatch(/^!2 devices: Are likely affected by a vulnerability that's exploited elsewhere: nas and tv > \/\?q=vuln\.kev/);
  expect(words({ exploited: [named("nas"), named("tv")], exploitedCount: 1_202 })[0]).toMatch(/^!1,202 devices: .*: nas, tv, and 1,200 more >/);
  expect(itemsOf({ ...nothing, exploited: [named("nas")], exploitedCount: 1, events })[0]!.at).toEqual(at(9));
});

const range = (cidr: string, ...watchers: [string, boolean][]) => ({ id: cidr, cidr, site: named("Lab"), notWatched: watchers.length > 0 ? { since: at(200), watchers: watchers.map(([name, offline]) => ({ who: named(name), offline })) } : undefined }) as unknown as RangeOccupancy;
const off = (name: string, hours = 200) => ({ eye: named(name), site: named("lab"), since: at(hours) });

test("an eye that's offline stays, however long ago that was, and says what nobody is watching", () => {
  expect(itemsOf({ ...nothing, offline: [off("north")] })[0]!.at).toEqual(at(200)); // events only go back a week
  expect(words({ offline: [off("north")] })).toEqual(["north: Is offline > /settings/eyes"]); // another one looks there too
  const missed = [range("192.0.2.0/24", ["north", true]), range("198.51.100.0/24", ["north", true], ["south", true]), range("203.0.113.0/24")];
  expect(words({ offline: [off("north")], ranges: missed.slice(0, 1) })).toEqual(["!north: Is offline, so nobody is watching 192.0.2.0/24 at Lab > /settings/eyes"]);
  expect(words({ offline: [off("north"), off("south")], ranges: missed })).toEqual([
    "!north: Is offline, so nobody is watching 2 ranges > /settings/eyes",
    "!south: Is offline, so nobody is watching 198.51.100.0/24 at Lab > /settings/eyes",
  ]);
  const many = ["a", "b", "c", "d"];
  expect(words({ offline: many.map((n) => off(n)), ranges: many.map((n) => range(`${n}/24`, [n, true])) })).toEqual(["!4 eyes: Are offline, so nobody is watching 4 ranges > /settings/eyes"]);
});

test("a range that its eye can't reach is there too", () => {
  expect(words({ ranges: [range("203.0.113.0/25", ["west", false])] })).toEqual(["!203.0.113.0/25: Isn't watched, because west can't look there > /settings/ranges"]);
});

test("that alerts reach nobody comes before everything else", () => {
  expect(words({ exploited: [named("nas")], exploitedCount: 1, unheard: at(3) })[0]).toBe("!Alerts: Reach nobody. Nothing has got through any channel for 3 hours. > /monitor/channels");
  expect(words({ unheard: null })).toEqual([]);
});

test("whoever hands out addresses without being known is urgent", () => {
  const rogue = (cidr = "", allowed = false) => event(1, "dhcp.rogue_server", { detail: { kind: "rogue_dhcp", server: "192.0.2.66", eye: { id: "e", name: "north" }, interface: "eth0", cidr, allowed } });
  expect(words({ events: [rogue("192.0.2.0/24")] })).toEqual(["!192.0.2.66: Hands out addresses on 192.0.2.0/24, and nobody has said that it belongs there > /monitor/events"]);
  expect(words({ events: [rogue()] })[0]).toContain("Hands out addresses, says north, and nobody has said that it belongs there");
  // Somebody has said since that it belongs there.
  expect(words({ events: [rogue("", true)] })).toEqual([]);
  expect(words({ events: [rogue("", true), rogue()] })).toHaveLength(1);
});

const heard = (server: string, days: number, allowed = false) => ({ server, allowed, first: at(24 * (days + 5)), last: at(24 * days) });
const segment = (...servers: ReturnType<typeof heard>[]) => ({ eye: named("north"), site: named("Office"), interface: "eth0", cidrs: ["192.0.2.0/24"], learning: false, more: 0, servers });

test("every DHCP server that nobody has allowed is there, however long ago it turned up", () => {
  const all = words({ dhcp: [segment(heard("192.0.2.1", 0, true), heard("192.0.2.66", 0), heard("192.0.2.67", 20)), { ...segment(heard("198.51.100.9", 0)), interface: "eth1", learning: true }] });
  expect(all).toHaveLength(2);
  expect(all[0]).toBe("!192.0.2.66: Hands out addresses on 192.0.2.0/24 at Office, and nobody has said that it belongs there > /monitor/events");
  expect(all[1]).toMatch(/^!192\.0\.2\.67: .* belongs there\. It was last heard on .+ > \/monitor\/events$/);
  // Somebody can make them up, and they mustn't push out everything else.
  const made = { ...segment(...Array.from({ length: 20 }, (_, i) => heard(`192.0.2.${100 + i}`, 0))), more: 7 };
  expect(words({ dhcp: [made] })).toEqual(["!27 DHCP servers: Hand out addresses on 192.0.2.0/24 at Office, and nobody has said that they belong there > /monitor/events"]);
});

test("the same DHCP server at many sites is one line, and says where", () => {
  const at_ = (n: number, server = "192.0.2.66") => ({ ...segment(heard(server, 0)), site: named(`Branch ${n}`), eye: named(`eye-${n}`) });
  expect(words({ dhcp: [at_(1)] })[0]).toContain("Hands out addresses on 192.0.2.0/24 at Branch 1, and");
  expect(words({ dhcp: [at_(1), at_(2), at_(3)] })).toEqual([expect.stringContaining("at 3 sites: Branch 1, Branch 2, and Branch 3, and nobody")]);
  expect(words({ dhcp: Array.from({ length: 17 }, (_, i) => at_(i)) })).toEqual([expect.stringContaining("at 17 sites: Branch 0, Branch 1, and 15 more, and nobody")]);
});

test("a new device behind an access point isn't said to be in the switch's port", () => {
  const place = tank!.locations.filter((l) => !l.to)[0]!;
  const fresh = (more: object) => words({ events: [event(1, "device.new", on(tank!.id, "tank"))], devices: new Map([[tank!.id, { ...tank!, edits: { ...tank!.edits, known: false }, locations: [{ ...place, ...more }] }]]) })[0];
  expect(fresh({ behind: { device: named("ap-lobby"), silent: true } })).toContain("belongs here. Behind ap-lobby, on sw-office Gi1/0/2 >");
  expect(fresh({ several: true })).toContain("belongs here. Somewhere behind sw-office Gi1/0/2 >");
});

test("the log is read to its end, and says so if that's too far", async () => {
  const pages = (count: number): Pick<MonitorApi, "events"> => ({ events: async (_, cursor = "0") => ({ events: [event(Number(cursor), "device.ip_conflict")], types: [], next: Number(cursor) + 1 < count ? String(Number(cursor) + 1) : undefined }) });
  const read = async (count: number) => allEvents(pages(count) as MonitorApi, { hideBaseline: true });
  expect(await read(3)).toMatchObject({ cut: false, events: [{}, {}, {}] });
  expect(await read(9)).toMatchObject({ cut: true });
});

test("what an event said only counts while the device is still like that", () => {
  const open = event(1, "service.database_open", on(bench!.id, "bench-pi"));
  const conflict = event(2, "device.ip_conflict", { ...on(bench!.id, "bench-pi"), detail: { kind: "ip_conflict", ip: "192.0.2.52", space: benchSpace, others: [{ id: "x", name: "spare-pi" }], gateways: [] } });
  const devices = (device: Device) => new Map([[bench!.id, device]]);
  expect(words({ events: [open, conflict], devices: devices(bench!) })).toEqual([
    `!bench-pi: Its Redis on port 6379 answers without a password > /device/${bench!.id}/services`,
    "!192.0.2.52: Is used by two devices: bench-pi and spare-pi > /?q=ip%3A192.0.2.52",
  ]);
  const repaired: Device = { ...bench!, services: bench!.services.map((s) => ({ ...s, noLogin: false })), bindings: bench!.bindings.map((b) => ({ ...b, contested: false })) };
  expect(words({ events: [open, conflict], devices: devices(repaired) })).toEqual([]);
  // A device that couldn't be asked about says nothing either way.
  expect(words({ events: [open, conflict] })).toEqual([]);
});

test("whoever has a router's address comes before everything else", () => {
  const vrrp = { protocol: "vrrp", group: 10, mac: "00:00:5e:00:01:0a" };
  const taken = event(5, "device.ip_conflict", { ...on(bench!.id, "bench-pi"), detail: { kind: "ip_conflict", ip: "192.0.2.52", space: benchSpace, others: [], gateways: [vrrp] } });
  const devices = new Map([[bench!.id, bench!]]);
  const all = itemsOf({ ...nothing, exploited: [named("nas")], exploitedCount: 1, events: [taken], devices });
  expect(all.map((i) => i.key)).toEqual([`conflict ${benchSpace.id} 192.0.2.52`, "exploited"]);
  expect(all[0]!.what).toContain("somebody may be reading everybody's traffic");
  // Two gateways can have the same address without any device.
  const two = event(3, "device.ip_conflict", { detail: { kind: "ip_conflict", ip: "192.0.2.1", space: { id: "a", name: "lab" }, others: [], gateways: [vrrp, { ...vrrp, group: 11 }] } });
  expect(words({ events: [two] })).toEqual(["!192.0.2.1: Is the address of two virtual gateways, VRRP group 10 and VRRP group 11. If that's no mistake, somebody may be reading everybody's traffic > /monitor/events"]);
});

test("a new device needs a look until somebody says that it belongs here", () => {
  const fresh = event(1, "device.new", on(tank!.id, "tank"));
  const with_ = (known: boolean, more: Partial<Device> = {}) => ({ events: [fresh], devices: new Map([[tank!.id, { ...tank!, ...more, edits: { ...tank!.edits, known } }]]) });
  expect(words(with_(false))).toEqual(["tank: Is new, and nobody has said that it belongs here. On sw-office Gi1/0/2 > /device/dev_02"]);
  expect(words(with_(false, { locations: [] }))[0]).toContain("belongs here. At Office");
  expect(words(with_(true))).toEqual([]);
});

test("the newest event of a kind about a device is looked into, and each address in a conflict", () => {
  const conflict = (hours: number, ip: string) => event(hours, "device.ip_conflict", { ...on("a"), detail: { kind: "ip_conflict", ip, space: named("lab"), others: [], gateways: [] } });
  const elsewhere = event(13, "device.ip_conflict", { ...on("a"), detail: { kind: "ip_conflict", ip: "192.0.2.1", space: named("branch"), others: [], gateways: [] } });
  const events = [elsewhere, event(1, "device.new", on("a")), event(3, "device.new", on("a")), event(6, "service.database_open", on("a")), event(7, "service.database_open", on("a")), event(8, "vuln.kev", on("a")), event(9, "device.new"), conflict(10, "192.0.2.1"), conflict(11, "192.0.2.2"), conflict(12, "192.0.2.1")];
  expect(toCheck(events).map((e) => e.id)).toEqual(["device.ip_conflict 13", "device.new 1", "service.database_open 6", "device.ip_conflict 10", "device.ip_conflict 11"]);
});

test("three new devices have a line, and those that somebody knows leave room for others", () => {
  const ids = ["a", "b", "c", "d", "e"];
  const devices = new Map(ids.map((id) => [id, { ...tank!, id, edits: { ...tank!.edits, known: id === "a" } }]));
  expect(itemsOf({ ...nothing, events: ids.map((id, i) => event(i, "device.new", on(id))), devices }).map((i) => i.who)).toEqual(["b", "c", "d"]);
});

test("an expired certificate says since when, and comes after what's urgent", () => {
  const expires = at(24 * 41);
  const service = { ...tank!.services.find((s) => s.certificate)!, port: 8443 };
  const old: Hit = { ...hit("nas"), services: [{ service: { ...service, certificate: { ...service.certificate!, expired: true, expires } }, matched: true, marks: [] }] };
  const [item] = itemsOf({ ...nothing, expired: [old] });
  expect(item).toMatchObject({ who: "nas", what: "Its certificate on port 8443 has expired", at: expires, to: "/device/nas/services", urgent: false });
  const many = itemsOf({ ...nothing, expired: Array.from({ length: 20 }, (_, i) => ({ ...old, id: `d${i}` })), offline: [off("north")], ranges: [range("192.0.2.0/24", ["north", true])] });
  expect(many).toHaveLength(21); // the page says how many there are
  expect(many[0]!.who).toBe("north");
});
