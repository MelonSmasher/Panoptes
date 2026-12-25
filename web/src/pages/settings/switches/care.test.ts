import { expect, test } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { Switch } from "../data/types";
import { careOf, cidrOf, nameFor } from "./care";

const sample = createSampleSettings({ byHand: true });
const [switches, network, logins] = await Promise.all([sample.switches(), sample.network(), sample.logins()]);
const known = { switches, managed: [], lists: new Map(), ranges: network.ranges, logins };
const shortly = (care: ReturnType<typeof careOf>) => care.groups.map((g) => [g.login?.name, g.gear.map((x) => x.one.settings.name).toSorted(), [...new Set(g.gear.map((x) => cidrOf(x.network)))]]);
const change = (name: string, by: (s: Switch) => Partial<Switch>) => switches.map((s) => (s.settings.name === name ? { ...s, ...by(s) } : s));

test("what was set up by hand goes by its login, and the networks come from the ranges", () => {
  const care = careOf(known);
  expect(shortly(care)).toEqual([
    [undefined, ["ap-lobby", "sw-office", "sw-rack-1", "sw-rack-2"], ["192.0.2.0/24"]],
    [undefined, ["sw-dock", "sw-yard"], ["198.51.100.0/24"]],
  ]);
  expect(care.cannot.map((c) => [c.one.settings.name, c.why.split(",")[0]])).toEqual([
    ["gw-tunnel", "it's read on port 1161"],
    ["sw-old", "it's read with a community string"],
  ]);
});

test("a community string is no reason for an offer, even once there's a network and the server would try", async () => {
  const api = createSampleSettings({ byHand: true });
  const { same } = await api.logins();
  const login = await api.shareLogin(same.find((s) => s.switches.length === 2)!.switches.map((s) => s.id), { name: "Dock" });
  const made = await api.createManagementNetwork({ cidr: "198.51.100.0/24", spaceId: "", siteId: "", loginIds: [login.id], eyeIds: ["eye_eye-warehouse"] });
  const list = await api.gear(made.id);
  expect(list.all.find((g) => g.name === "sw-old")?.handOverKey).not.toBe("");
  const care = careOf({ ...known, switches: await api.switches(), managed: [made], lists: new Map([[made.id, list]]), logins: await api.logins() });
  expect(shortly(care)[1]).toEqual(["Dock", ["sw-dock", "sw-yard"], ["198.51.100.0/24"]]);
  expect(care.cannot.map((c) => c.one.settings.name)).toContain("sw-old");
});

test("each reason for staying as it is", () => {
  const why = (by: (s: Switch) => Partial<Switch>) => careOf({ ...known, switches: change("sw-dock", by) }).cannot.find((c) => c.one.settings.name === "sw-dock")?.why;
  expect(why((s) => ({ settings: { ...s.settings, address: "2001:db8::1" } }))).toContain("IPv6");
  expect(why((s) => ({ settings: { ...s.settings, address: "10.99.0.1" } }))).toContain("in none of your ranges");
  expect(why((s) => ({ access: { ...s.access!, priv: "none" } }))).toContain("isn't encrypted");
  // The same address in another address space is another place.
  expect(why(() => ({ space: { id: "elsewhere", name: "elsewhere" } }))).toContain("in none of your ranges");
  const large = network.ranges.map((r) => (r.settings.cidr === "198.51.100.0/24" ? { ...r, settings: { ...r.settings, cidr: "198.0.0.0/8" } } : r));
  expect(careOf({ ...known, ranges: large }).cannot.map((c) => c.why)).toContainEqual(expect.stringContaining("198.0.0.0/8 is too large"));
  // Nobody reads these, so there's nothing to look after.
  for (const gone of [{ poller: undefined }, { access: undefined }, { outSince: new Date() }, { displaced: new Date() }]) {
    const care = careOf({ ...known, switches: change("sw-dock", () => gone) });
    expect([...care.cannot.map((c) => c.one), ...care.groups.flatMap((g) => g.gear.map((x) => x.one))].map((s) => s.settings.name)).not.toContain("sw-dock");
  }
});

test("a range around a network that's there isn't offered, because the server takes no two that overlap", async () => {
  const api = createSampleSettings({ byHand: true });
  const login = await api.createLogin("Core", { version: "v3", user: "core", auth: "sha256", authPassphrase: "one two three four", priv: "aes128", privPassphrase: "five six seven eight" });
  const made = await api.createManagementNetwork({ cidr: "198.51.100.128/25", spaceId: "", siteId: "", loginIds: [login.id], eyeIds: ["eye_eye-warehouse"] });
  const list = await api.gear(made.id);
  const care = careOf({ ...known, managed: [made], lists: new Map([[made.id, list]]) });
  expect(shortly(care).map((g) => g[1])).toEqual([["ap-lobby", "sw-office", "sw-rack-1", "sw-rack-2"]]);
  expect(care.cannot.find((c) => c.one.settings.name === "sw-dock")!.why).toContain("198.51.100.0/24 overlaps with 198.51.100.128/25");
});

test("nobody is dropped without a word when the server can't look after any in a network", async () => {
  const api = createSampleSettings({ byHand: true });
  const login = await api.createLogin("Core", { version: "v3", user: "core", auth: "sha256", authPassphrase: "one two three four", priv: "aes128", privPassphrase: "five six seven eight" });
  const made = await api.createManagementNetwork({ cidr: "198.51.100.0/24", spaceId: "", siteId: "", loginIds: [login.id], eyeIds: ["eye_eye-warehouse"] });
  const full = await api.gear(made.id);
  const why = (list?: typeof full) => careOf({ ...known, managed: [made], lists: new Map(list ? [[made.id, list]] : []) }).cannot.find((c) => c.one.settings.name === "sw-dock")?.why;
  const none = full.all.map((g) => ({ ...g, handOverKey: "" }));
  expect(why({ ...full, all: none, canRead: false, cannotRead: "none of its logins is for SNMPv3" })).toBe("none of its logins is for SNMPv3");
  expect(why({ ...full, all: [], more: 3 })).toContain("more in 198.51.100.0/24 than fits in its list");
  expect(why()).toContain("can't be loaded now");
  // One that has turned the network down can be tried again, and says what came of it.
  const again = full.all.map((g) => (g.name === "sw-dock" ? { ...g, why: "it has turned down every login" } : g));
  expect(careOf({ ...known, managed: [made], lists: new Map([[made.id, { ...full, all: again }]]) }).groups.flatMap((g) => g.gear).find((g) => g.one.settings.name === "sw-dock")?.why).toBe("it has turned down every login");
  // It's being tried as long as it's read as before. One of the network's whose login is kept back says why, too, and isn't.
  const says = (state: "read" | "alone") => careOf({ ...known, managed: [made], lists: new Map([[made.id, { ...full, all: none.map((g) => ({ ...g, state, why: "it says why" })) }]]) }).trying.map((t) => t.one.settings.name).toSorted();
  expect([says("read"), says("alone")]).toEqual([["sw-dock", "sw-yard"], []]);
  // One that's looked after already has no key either, and that's no reason to name it.
  expect(why({ ...full, all: none })).toBeUndefined();
});

test("ranges within each other become one network, because two can't overlap", () => {
  const [office] = network.ranges.filter((r) => r.settings.cidr === "192.0.2.0/24" && r.space.name === "main");
  const inner = { ...office!, id: "inner", settings: { ...office!.settings, cidr: "192.0.2.16/28" } };
  const care = careOf({ ...known, ranges: [...network.ranges, inner] });
  expect(care.groups[0]!.gear.map((x) => cidrOf(x.network))).toEqual(Array(4).fill("192.0.2.0/24"));
  // If all of them are in the smaller one, that's enough.
  const racks = switches.filter((s) => s.settings.name.startsWith("sw-rack"));
  expect(careOf({ ...known, switches: racks, ranges: [...network.ranges, inner] }).groups[0]!.gear.map((x) => cidrOf(x.network))).toEqual(["192.0.2.16/28", "192.0.2.16/28"]);
});

test("a login that they take already is used, and so is one with the same credentials", async () => {
  const api = createSampleSettings({ byHand: true });
  const { same } = await api.logins();
  await api.shareLogin([same[0]!.switches[0]!.id], { name: "Office gear" });
  const care = careOf({ ...known, switches: await api.switches(), logins: await api.logins() });
  expect(care.groups[0]!.login?.name).toBe("Office gear");
  expect(care.groups[0]!.gear).toHaveLength(4);
});

test("a network has five logins at most, and the others stay as they are", () => {
  const many = Array.from({ length: 7 }, (_, i): Switch => ({ ...switches.find((s) => s.settings.name === "sw-office")!, id: `x${i}`, settings: { ...switches[0]!.settings, name: `sw-${i}`, address: `192.0.2.${30 + i}`, port: 161 }, access: { version: "v3", user: "u", auth: "sha256", priv: "aes128", login: { id: `l${i}`, name: `L${i}` } } }));
  const care = careOf({ ...known, switches: many, logins: { all: [], same: [] } });
  expect(care.groups).toHaveLength(5);
  expect(care.cannot).toHaveLength(2);
  expect(care.cannot[0]!.why).toContain("more than 5 logins");
});

test("a login's name is the place, or its device", () => {
  const [office] = careOf(known).groups;
  expect(nameFor(office!, [])).toBe("Office");
  const everywhere = { ...office!, gear: office!.gear.map((x, i) => ({ ...x, one: { ...x.one, site: { id: `s${i}`, name: `Site ${i}` } } })) };
  expect(nameFor(everywhere, [])).toBe("Network gear");
  expect(nameFor(office!, [{ name: "office" }])).toBe(`Like ${office!.gear[0]!.one.settings.name}`);
});
