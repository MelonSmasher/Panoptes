import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { Code, ConnectError } from "@connectrpc/connect";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { Gear, GearList, ManagementNetwork, SettingsApi, SnmpCredentials } from "../data/types";
import { renderSettings } from "../testing";

const v3: SnmpCredentials = { version: "v3", user: "panoptes", auth: "sha256", authPassphrase: "first secret", priv: "aes128", privPassphrase: "second secret" };
const page = () => screen.getByRole("main").textContent;

const one = (n: number, state: Gear["state"], more: Partial<Gear> = {}): Gear => ({
  key: "", addresses: [`192.0.2.${n}`], name: `sw-${n}`, kind: "switch", maker: "", mac: "", deviceId: "", state, why: "", help: "", marks: ["lldp"], ticked: false, bothAnswer: false, handOverKey: "", handOverProblem: "", ...more,
  // As the server says it.
  needsPerson: more.needsPerson ?? (!more.scheduled && !more.nextTry && (["refused", "unreachable", "unclear", "waits"].includes(state) || (state === "alone" && !more.key))),
});
const listOf = (all: Gear[], more: Partial<GearList> = {}): GearList => ({ all, more: 0, canRead: true, cannotRead: "", revision: "1", goesOn: { logins: [], eyes: [] }, paused: [], shortLogins: [], seesLittle: "", ...more });

/** A page with some networks, each with what's in it. */
async function withNetworks(some: { more?: Partial<ManagementNetwork>; list: GearList }[], api: Partial<SettingsApi> = {}) {
  const sample = createSampleSettings();
  const login = await sample.createLogin("Office switches", v3);
  const online = (await sample.switches()).find((s) => s.state === "ok")!;
  // Each is a device of its own, because one that's in many networks counts once.
  const read = some.flatMap(({ list }) => list.all).filter((g) => g.state === "read" && !g.record);
  const devices = read.map((_, i) => ({ ...online, id: i === 0 ? online.id : `${online.id}-${i}` }));
  read.forEach((g, i) => (g.record = { id: devices[i]!.id, name: g.name }));
  const networks = some.map(({ more }, i): ManagementNetwork => ({
    id: `n${i}`, settings: { cidr: i === 0 ? "192.0.2.0/24" : `10.0.${i}.0/24`, spaceId: "s", siteId: "", loginIds: [login.id], eyeIds: ["e"] }, space: { id: "s", name: "main" }, site: { id: "x", name: "Office" },
    logins: [{ id: login.id, name: login.name }], eyes: [{ id: "e", name: "eye-office" }], because: [], since: new Date(), ...more,
  }));
  return { ...sample, switches: async (signal?: AbortSignal) => [...(await sample.switches(signal)), ...devices.slice(1)], managementNetworks: async () => networks, gear: async (id: string) => some[Number(id.slice(1))]!.list, allGear: async () => Object.fromEntries(some.map(({ list }, i) => [`n${i}`, { all: list.all, more: list.more, isPaused: list.paused.length > 0 }])), ...api };
}

test("the empty page is the form, and saving it is all that it takes", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const gone = new Set((await sample.switches()).map((s) => s.id));
  const addNetworks = vi.fn(sample.addNetworks);
  renderSettings("/settings/switches", { api: { ...sample, addNetworks, switches: async (signal?: AbortSignal) => (await sample.switches(signal)).filter((s) => !gone.has(s.id)) } });
  // It begins with the login. Nobody has to say what they are, and the steps come after what they need.
  const first = await screen.findByLabelText("Passphrase for authentication");
  const steps = screen.getByLabelText<HTMLSelectElement>("Show the steps for");
  expect(first.compareDocumentPosition(steps) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(steps.value).not.toBe("");
  await user.type(first, "a long passphrase 1");
  await user.type(screen.getByLabelText("Passphrase for encryption"), "a long passphrase 2");
  await user.click(screen.getByRole("checkbox", { name: "192.0.2.0/24 in main" }));
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(addNetworks).toHaveBeenCalledTimes(1));
  const [{ login, networks }] = addNetworks.mock.calls[0]!;
  expect(login).toMatchObject({ name: "Network gear", access: { version: "v3", user: "panoptes", authPassphrase: "a long passphrase 1" } });
  expect(networks.map((n) => n.cidr)).toEqual(["192.0.2.0/24"]);
  // What's found is there without anything else to do.
  await screen.findByRole("heading", { level: 3, name: /192\.0\.2\.0\/24/ });
  expect(await screen.findByText(/^Saved 192\.0\.2\.0\/24\.$/)).toBeTruthy();
  await screen.findByRole("region", { name: "1 refused the login" });
  expect(page()).toMatch(/Panoptes has looked for gear here since .*, with the login Network gear\./);
});

test("nothing on the way has to be confirmed, whatever the login is", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const addNetworks = vi.fn(sample.addNetworks);
  renderSettings("/settings/switches/find", { api: { ...sample, addNetworks } });
  await user.click(await screen.findByRole("radio", { name: /SNMPv2c/ }));
  const secret = screen.getByLabelText("Community string");
  expect(document.getElementById(secret.getAttribute("aria-describedby")!)!.textContent).toContain("Whoever can listen in these networks can read it.");
  await user.type(secret, "for-reading");
  await user.type(screen.getByLabelText("Others"), "10.1.0.0/24, 10.1.0.0/24 10.1.0.64/26{enter}10.2.0.7/24");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(addNetworks).toHaveBeenCalledTimes(1));
  expect(addNetworks.mock.calls[0]![0].networks.map((n) => n.cidr)).toEqual(["10.1.0.0/24", "10.2.0.0/24"]);
  expect(addNetworks.mock.calls[0]![0].login).toMatchObject({ access: { version: "v2c", community: "for-reading" } });
  cleanup();
  // A short passphrase is said, and saved.
  renderSettings("/settings/switches/find", { api: { ...sample, addNetworks } });
  await user.click(await screen.findByRole("radio", { name: "A new one" }));
  await user.type(await screen.findByLabelText("Passphrase for authentication"), "shorter 1");
  await user.type(screen.getByLabelText("Passphrase for encryption"), "shorter 2");
  await screen.findByText("With fewer than 16 characters, it can be guessed.");
  expect(screen.queryByRole("checkbox", { name: /I know/ })).toBeNull();
});

test("what can't be saved says so where it was typed, and keeps the rest", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  await sample.createLogin("Office switches", v3);
  const addNetworks = vi.fn(async (): Promise<ManagementNetwork[]> => Promise.reject(new ConnectError("no eye gets to 10.9.0.0/24", Code.InvalidArgument)));
  renderSettings("/settings/switches/find", { api: { ...sample, addNetworks } });
  const more = await screen.findByLabelText("Others");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("Tick a network, or type one here.")).toBeTruthy();
  await user.type(more, "10.9.0.0/24 lab");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText('"lab" isn\'t a network. Write it like 192.0.2.0/24.')).toBeTruthy();
  expect(addNetworks).not.toHaveBeenCalled();
  await user.clear(more);
  await user.type(more, "10.9.0.0/24");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/no eye gets to 10\.9\.0\.0\/24/i);
  expect((more as HTMLTextAreaElement).value).toBe("10.9.0.0/24");
});

test("a network says why it's there, and can be left alone and back", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ byHand: true });
  const leaveNetworkAlone = vi.fn(sample.leaveNetworkAlone);
  renderSettings("/settings/switches", { api: { ...sample, leaveNetworkAlone } });
  await waitFor(() => expect(page()).toMatch(/Panoptes has looked for more gear here since .*, because you added sw-office, sw-rack-1 and 2 others\./));
  // It goes by the gear that was set up by hand, so there's nothing to change about it.
  expect(screen.queryByRole("button", { name: "Edit 192.0.2.0/24" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Leave this network alone 192.0.2.0/24" }));
  await waitFor(() => expect(page()).toMatch(/Left alone since [^.]*\./));
  expect(leaveNetworkAlone).toHaveBeenCalledWith("managed_office", true);
  expect(screen.queryByRole("region", { name: /refused the login/ })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Look for gear here again 192.0.2.0/24" }));
  await waitFor(() => expect(page()).toContain("because you added"));
});

test("a network with a login that can be read on the way says so", async () => {
  const sample = createSampleSettings();
  const open = await sample.createLogin("Old switches", { version: "v2c", community: "x", byVrf: {} });
  const api = await withNetworks([{ list: listOf([one(1, "read")]), more: { settings: { cidr: "192.0.2.0/24", spaceId: "s", siteId: "", loginIds: [open.id], eyeIds: ["e"] } } }], { logins: sample.logins });
  renderSettings("/settings/switches", { api });
  await waitFor(() => expect(page()).toContain("Whoever can listen in this network can read it."));
});

test("where reading by itself is switched off, nothing is promised", async () => {
  const api = await withNetworks([{ list: listOf([one(1, "waits")], { canRead: false, cannotRead: "Panoptes only lists gear for now, and doesn't read any by itself" }) }], { readsGear: async () => false });
  renderSettings("/settings/switches", { api });
  await waitFor(() => expect(page()).toContain("Gear here takes the login Office switches."));
  expect(page()).toContain("Panoptes only lists gear for now, and doesn't read any by itself.");
  expect(page()).not.toContain("Panoptes has looked for");
  expect(await screen.findByRole("button", { name: "Add sw-1" })).toBeTruthy();
});

test("each device can be left out, whether it's read or not", async () => {
  const user = userEvent.setup();
  const readGear = vi.fn(async () => ({ reading: 0, changed: [] as Gear[] }));
  const takeOutOfService = vi.fn(async () => (await createSampleSettings().switches())[0]!);
  const api = await withNetworks([{ list: listOf([one(1, "read", { record: { id: "r1", name: "sw-1" } }), one(2, "refused", { key: "k2" }), one(3, "alone")]) }], { readGear, takeOutOfService });
  renderSettings("/settings/switches", { api });
  await user.click(await screen.findByRole("button", { name: "Leave out sw-1" }));
  await screen.findByText(/^sw-1 is left out\./);
  expect(takeOutOfService).toHaveBeenCalledWith("r1");
  await user.click(screen.getByRole("button", { name: "Leave out sw-2" }));
  await screen.findByText(/^sw-2 is left out\./);
  expect(readGear).toHaveBeenCalledWith("n0", "1", [{ key: "k2", read: false }], [], true, []);
  expect(screen.queryByRole("button", { name: "Leave out sw-3" })).toBeNull(); // the server has nothing to say about it
});

test("twenty networks are a line each, with those that need a look first", async () => {
  const user = userEvent.setup();
  const some = Array.from({ length: 20 }, (_, i) => ({
    more: i === 19 ? { leftAloneAt: new Date() } : {},
    list: listOf([...Array.from({ length: 6 }, (_, k) => one(k + 1, "read")), ...(i === 7 ? [one(9, "refused", { why: "it refused the login" })] : [])]),
  }));
  renderSettings("/settings/switches", { api: await withNetworks(some) });
  // What's left alone doesn't count.
  await screen.findByRole("heading", { level: 2, name: "114 are read, 1 needs a look in 20 networks" }, { timeout: 10_000 });
  const lines = [...document.querySelectorAll(".net__line")].map((s) => s.textContent);
  expect(lines).toHaveLength(20);
  expect(lines[0]).toBe("10.0.7.0/246 are read, 1 needs a look");
  expect(lines[19]).toBe("10.0.19.0/24Left alone");
  const first = document.querySelector<HTMLElement>(".net--line")!;
  const line = within(first).getByRole("button", { expanded: false });
  await user.click(line);
  expect(line.getAttribute("aria-expanded")).toBe("true");
  expect((await within(first).findByRole("region", { name: "1 refused the login" })).textContent).toContain("It refused the login.");
}, 20_000);

test("a few networks are open, and what's fine is folded away once it's many", async () => {
  renderSettings("/settings/switches", { api: await withNetworks([{ list: listOf([...Array.from({ length: 7 }, (_, k) => one(k + 1, "read")), one(9, "unreachable", { why: "it hasn't answered", triedAt: new Date() })]) }]) });
  const silent = await screen.findByRole("region", { name: "1 doesn't answer" });
  expect(silent.closest("details")).toBeNull();
  expect(screen.getByText("7 are read", { selector: "summary" })).toBeTruthy();
  expect(document.querySelector(".net--line")).toBeNull();
  expect(screen.getByRole("img", { name: "192.0.2.0/24: 1 doesn't answer, 7 are read" }).querySelectorAll("i")).toHaveLength(8);
});

test("an alert leads to its network, also once that's gone", async () => {
  const api = await withNetworks([{ list: listOf([one(1, "refused")]) }]);
  renderSettings("/settings/switches?gear=n0", { api });
  await screen.findByRole("heading", { level: 1, name: "Gear in 192.0.2.0/24" });
  await screen.findByRole("region", { name: "1 refused the login" });
  cleanup();
  renderSettings("/settings/switches?gear=gone", { api });
  await screen.findByText("This network isn't here any more");
});

test("names from the network are only text, and the page can be used by everybody", async () => {
  const api = await withNetworks([{ list: listOf([one(1, "refused", { name: "<b>core</b>\u202e", why: "it says <img src=x>" })]), more: { because: [{ id: "x", name: "sw\u202e" }] } }, { list: listOf([]) }]);
  renderSettings("/settings/switches", { api });
  await screen.findByRole("region", { name: "1 refused the login" });
  expect(screen.getByRole("main").querySelector("b, img[src]")).toBeNull();
  expect(page()).not.toContain("\u202e");
  expect((await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } })).violations.map((v) => v.id)).toEqual([]);
}, 20_000);

test("what says that it's a switch in a network with gear is in that network's list, and nowhere else", async () => {
  const sample = createSampleSettings();
  const { open } = await sample.suggestions();
  expect(open.map((s) => s.addresses[0])).toContain("192.0.2.9");
  const api = await withNetworks([{ list: listOf([one(9, "trying", { name: "sw-lab" })]) }]);
  const spaceId = open.find((s) => s.addresses[0] === "192.0.2.9")!.settings.spaceId;
  renderSettings("/settings/switches", { api: { ...api, managementNetworks: async () => (await api.managementNetworks()).map((n) => ({ ...n, space: { ...n.space, id: spaceId || n.space.id } })) } });
  const others = (await screen.findByRole("heading", { level: 2, name: "Found on your networks" })).closest("section")!;
  expect(others.textContent).toContain("in networks where Panoptes doesn't look for it");
  expect(others.textContent).toContain("sw-yard");
  expect(others.textContent).not.toContain("sw-lab");
  expect(document.querySelector("article.net")!.textContent).toContain("sw-lab");
});

test("what was set up by hand stands apart from what Panoptes has found", async () => {
  const api = await withNetworks([{ list: listOf([one(1, "read")]) }]);
  const [first, ...rest] = await api.switches();
  renderSettings("/settings/switches", { api: { ...api, switches: async () => [first!, ...rest.map((s) => ({ ...s, found: true, state: "ok" as const }))] } });
  const own = (await screen.findByRole("heading", { level: 2, name: "Set up by hand" })).closest("section")!;
  // They're in no network that's looked at any more, so nobody reads them.
  const user = userEvent.setup();
  await user.click(await within(own).findByText(`${rest.length} found by Panoptes, and not read`));
  const found = within(own).getByText(`${rest.length} found by Panoptes, and not read`).closest("details")!;
  expect(found.textContent).toContain(rest[0]!.settings.name);
  expect(found.textContent).not.toContain(first!.settings.name);
});

test("whoever reads why something isn't read also reads whether it's asked again by itself", async () => {
  const soon = new Date(Date.now() + 40 * 60_000);
  renderSettings("/settings/switches", { api: await withNetworks([{ list: listOf([one(1, "refused", { triedAt: new Date() }), one(2, "unreachable", { triedAt: new Date(), nextTry: soon }), one(3, "unreachable", { triedAt: new Date(), gaveUp: true }), one(4, "unreachable", { triedAt: new Date() })]) }]) });
  expect((await screen.findByRole("region", { name: "1 refused the login" })).textContent).toContain("and asks again once the login is changed");
  expect(screen.getByRole("region", { name: "1 is being looked at" }).textContent).toContain("and asks again in 40 minutes");
  const [gaveUp, silent] = within(screen.getByRole("region", { name: "2 don't answer" })).getAllByRole("listitem");
  expect(gaveUp!.textContent).toContain("and doesn't ask again by itself");
  // Its eye still asks it once a day, and it goes on once it answers.
  expect(silent!.textContent).not.toContain("by itself");
});

test("a network that still waits from before can be begun", async () => {
  const user = userEvent.setup();
  const leaveNetworkAlone = vi.fn(async (): Promise<ManagementNetwork> => (await api.managementNetworks())[0]!);
  const api = await withNetworks([{ list: listOf([]), more: { since: undefined } }], { leaveNetworkAlone });
  renderSettings("/settings/switches", { api });
  await waitFor(() => expect(page()).toContain("Nothing new is read here yet."));
  await user.click(screen.getByRole("button", { name: "Look for gear here 192.0.2.0/24" }));
  expect(leaveNetworkAlone).toHaveBeenCalledWith("n0", false);
});

test("when both joined devices answer, the list links to where the decision can be undone", async () => {
  const both = one(7, "read", { bothAnswer: true, why: "somebody has made it one with another one", looksLike: { id: "dev_x", name: "sw-old\u202e" } });
  renderSettings("/settings/switches", { api: await withNetworks([{ list: listOf([both]) }]) });
  const read = await screen.findByRole("region", { name: "1 is read" });
  expect(read.textContent).toContain("Somebody has made it one with another one.");
  expect(read.textContent).not.toContain("It may be");
  expect(within(read).getByRole("link", { name: /^Undo it on the page of sw-old/ }).getAttribute("href")).toBe("/device/dev_x");
});

test("during the hour after a restore Leave remains available", async () => {
  const user = userEvent.setup();
  const leaveNetworkAlone = vi.fn(async (): Promise<ManagementNetwork> => (await api.managementNetworks())[0]!);
  const api = await withNetworks([{ list: listOf([]), more: { since: undefined, goesOn: true } }], { leaveNetworkAlone });
  renderSettings("/settings/switches", { api });
  await screen.findByText(/After a restore/);
  await user.click(screen.getByRole("button", { name: "Leave this network alone 192.0.2.0/24" }));
  expect(leaveNetworkAlone).toHaveBeenCalledWith("n0", true);
});

test.each([["login", "its login has changed"], ["eye", "its eye is another one"]] as const)("a network with another %s than in the backup says why nothing new is read", async (outdated, why) => {
  const api = await withNetworks([{ list: listOf([]), more: { since: undefined, goesOn: false, outdated } }]);
  renderSettings("/settings/switches", { api });
  await screen.findByText(`Nothing new is read here: ${why} since the backup.`);
  expect(screen.getByRole("button", { name: "Look for gear here 192.0.2.0/24" })).toBeTruthy();
  expect(page()).not.toContain("After a restore");
});

test("a record whose eye is offline counts as a problem, also in the headline", async () => {
  const [device] = await createSampleSettings().switches();
  const offline = { ...device!, state: "waiting" as const, found: true, message: "Its eye is offline.", needsPerson: true };
  const api = await withNetworks([{ list: listOf([one(1, "read", { record: { id: offline.id, name: offline.settings.name } })]) }], { switches: async () => [offline] });
  renderSettings("/settings/switches", { api });
  await screen.findByRole("heading", { level: 2, name: "1 needs a look" });
  expect(screen.getByRole("img", { name: "192.0.2.0/24: 1 isn't read" })).toBeTruthy();
  expect(within(screen.getByRole("article")).getByRole("region", { name: "1 isn't read" }).textContent).toContain("Its eye is offline.");
  // It's on the page once, and all that can be done about it is there.
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Details sw-1" }));
  expect(screen.getAllByRole("button", { name: "Leave out sw-1" })).toHaveLength(1);
  for (const what of ["Test", "Read now", "Edit"]) expect(screen.getAllByRole("button", { name: `${what} ${offline.settings.name}` })).toHaveLength(1);
  expect(screen.queryByRole("button", { name: `Take out of service ${offline.settings.name}` })).toBeNull();
  expect(screen.getByText("Nothing else is set up by hand.")).toBeTruthy();
});

test("one that's read with something missing isn't called unread", async () => {
  const [device] = await createSampleSettings().switches();
  const partly = { ...device!, state: "warning" as const, found: true, message: "It doesn't say who its neighbors are.", needsPerson: true };
  const api = await withNetworks([{ list: listOf([one(1, "read", { record: { id: partly.id, name: partly.settings.name } })]) }], { switches: async () => [partly] });
  renderSettings("/settings/switches", { api });
  await screen.findByRole("heading", { level: 2, name: "1 needs a look" });
  expect(within(screen.getByRole("article")).getByRole("region", { name: "1 read, but something is missing" }).textContent).toContain("who its neighbors are");
  expect(screen.queryByRole("region", { name: "1 isn't read" })).toBeNull();
});

test("a failed list doesn't claim nothing was found", async () => {
  const api = await withNetworks([{ list: listOf([]) }], { gear: async () => { throw new ConnectError("unavailable", Code.InvalidArgument); } });
  renderSettings("/settings/switches", { api });
  await screen.findByText("Couldn't load the readings for 192.0.2.0/24.", {}, { timeout: 10_000 });
  expect(within(screen.getByRole("article")).queryByText("Nothing found yet.")).toBeNull();
  cleanup();
  renderSettings("/settings/switches", { api: { ...api, allGear: async () => { throw new ConnectError("unavailable", Code.InvalidArgument); } } });
  await screen.findByRole("heading", { level: 2, name: "The readings couldn't be loaded" }, { timeout: 10_000 });
});

const offer = { address: "192.0.2.1", mac: "", logins: [{ id: "a", name: "First" }, { id: "b", name: "Second" }], routed: true, forAddress: true, answersV3: false, cannot: "", help: "" };

test("a record waiting for address approval is offered the right login", async () => {
  const user = userEvent.setup();
  const readGearOverV2c = vi.fn(async () => ({ reading: 1, notRead: [] }));
  const row = one(1, "waits", { v2c: offer, record: { id: "s", name: "sw-1" }, why: "the address has changed" });
  const api = await withNetworks([{ list: listOf([row], { canRead: false }) }], { readGearOverV2c });
  renderSettings("/settings/switches", { api });
  const region = await within(await screen.findByRole("article")).findByRole("region", { name: "1 waiting" });
  expect(region.textContent).toContain("The address has changed.");
  expect(region.textContent).toContain("so whoever has this address gets the community string.");
  await user.selectOptions(within(region).getByLabelText("Login for sw-1"), "b");
  await user.click(within(region).getByRole("button", { name: "Read it again sw-1" }));
  expect(readGearOverV2c).toHaveBeenCalledWith("n0", "1", "b", [expect.objectContaining({ address: offer.address })], []);
});

test("leaving out an entry that changed reports failure", async () => {
  const user = userEvent.setup();
  const readGearOverV2c = vi.fn(async () => ({ reading: 0, notRead: [{ address: offer.address, why: "changed", help: "look again" }] }));
  const api = await withNetworks([{ list: listOf([one(1, "waits", { v2c: offer })], { canRead: false }) }], { readGearOverV2c });
  renderSettings("/settings/switches", { api });
  await user.click(await screen.findByRole("button", { name: "Leave out sw-1" }));
  await screen.findByText(/isn't as it was in the list/);
  expect(page()).not.toContain("sw-1 is left out.");
});

test("when only listing, a stored community string cannot hide Add", async () => {
  const api = await withNetworks([{ list: listOf([one(1, "waits", { v2c: offer })], { canRead: false }), more: { settings: { cidr: "192.0.2.0/24", spaceId: "s", siteId: "", loginIds: ["a"], eyeIds: ["e"], sendsV2c: true } } }], { readsGear: async () => false });
  renderSettings("/settings/switches", { api });
  await screen.findByRole("button", { name: "Add sw-1" });
  expect(page()).not.toContain("being looked at");
  expect(screen.queryByRole("button", { name: "Leave out sw-1" })).toBeNull();
});

test("adding one device explains where its login can go", async () => {
  renderSettings("/settings/switches/add");
  await screen.findByText(/Panoptes also looks for more gear in its network with it/);
  expect(page()).not.toContain("Only this one is read with it.");
});

test("a selection lost to a refresh stops the entire save and leaves the draft open", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const login = await sample.createLogin("Office", v3);
  const addNetworks = vi.fn(sample.addNetworks);
  const switches = vi.fn(async () => [] as Awaited<ReturnType<typeof sample.switches>>);
  renderSettings("/settings/switches", { api: { ...sample, addNetworks, switches } });
  await user.click(await screen.findByRole("checkbox", { name: "192.0.2.0/24 in main" }));
  await user.type(screen.getByLabelText("Others"), "198.51.100.0/24");
  switches.mockResolvedValue(await sample.switches());
  await sample.addNetworks({ login: { id: login.id }, networks: [{ cidr: "192.0.2.0/24", spaceId: "aspace_main" }] });
  await screen.findByText(/is no longer available/, {}, { timeout: 16_000 });
  await user.click(screen.getByRole("button", { name: "Save" }));
  await screen.findByText(/network you selected has changed/);
  expect(addNetworks).not.toHaveBeenCalled();
  expect((screen.getByRole("textbox", { name: /Networks|Others/ }) as HTMLTextAreaElement).value).toBe("198.51.100.0/24");
}, 25_000);

test("a changed decision is reported, and a different row can still be left out", async () => {
  const user = userEvent.setup();
  const excluded = one(2, "alone", { key: "k2", why: "the address is excluded", help: "check the exclusion" });
  const refused = one(1, "refused", { key: "k1", why: "it refused this login", help: "check the user name" });
  const readGear = vi.fn(async () => ({ reading: 0, changed: [refused] }));
  const api = await withNetworks([{ list: listOf([refused, excluded, one(3, "waits", { key: "k3" })], { more: 12, seesLittle: "only attached devices are visible" }) }], { readGear });
  renderSettings("/settings/switches", { api });
  const region = await screen.findByRole("region", { name: "1 refused the login" });
  expect(region.textContent).toContain("Check the user name.");
  expect(page()).toContain("12 more don't fit in this list.");
  expect(page()).toContain("Only attached devices are visible.");
  expect(screen.getByRole("button", { name: "Read it all the same sw-2" })).toBeTruthy();
  await user.click(within(region).getByRole("button", { name: "Leave out sw-1" }));
  expect((await within(region).findByRole("alert")).textContent).toContain("Look at it again");
  expect(page()).not.toContain("sw-1 is left out.");
  readGear.mockResolvedValue({ reading: 0, changed: [] });
  await user.click(screen.getByRole("button", { name: "Leave out sw-3" }));
  await screen.findByText(/^sw-3 is left out\./);
});

test("the keyboard can retry a refusal after a conflict without sending the other login", async () => {
  const user = userEvent.setup();
  const readGear = vi.fn(async () => ({ reading: 1, changed: [] as Gear[] }));
  readGear.mockRejectedValueOnce(new ConnectError("Look at the list again", Code.Aborted));
  const readGearOverV2c = vi.fn(async () => ({ reading: 0, notRead: [] }));
  const row = one(1, "refused", { key: "k1", v2c: offer, why: "it refused the login" });
  renderSettings("/settings/switches", { api: await withNetworks([{ list: listOf([row]) }], { readGear, readGearOverV2c }) });
  const retry = await screen.findByRole("button", { name: "Try it again sw-1" });
  retry.focus();
  await user.keyboard("{Enter}");
  await screen.findByRole("alert");
  retry.focus();
  await user.keyboard("{Enter}");
  await waitFor(() => expect(readGear).toHaveBeenCalledTimes(2));
  expect(readGear).toHaveBeenLastCalledWith("n0", "1", [{ key: "k1", read: true }], [], true, []);
  expect(readGearOverV2c).not.toHaveBeenCalled();
});

test("an earlier network that is waiting has one action, and no false progress", async () => {
  const api = await withNetworks([{ more: { since: undefined, goesOn: false }, list: listOf([one(1, "waits", { key: "k1" })]) }]);
  renderSettings("/settings/switches", { api });
  await screen.findByRole("button", { name: "Look for gear here 192.0.2.0/24" });
  expect(page()).not.toContain("being looked at");
  expect(within(screen.getByRole("article")).getByRole("region", { name: "1 waiting" })).toBeTruthy();
});

test("access points that a controller manages are folded away, with the reason said once", async () => {
  const user = userEvent.setup();
  const why = "it hasn't answered over SNMPv3, as is usual for an access point with a controller";
  const managed = Array.from({ length: 30 }, (_, i) => one(100 + i, "known", { name: `ap-${i}`, kind: "access point", why }));
  const api = await withNetworks([{ list: listOf([one(1, "read"), ...managed]) }]);
  renderSettings("/settings/switches", { api });
  await screen.findByRole("heading", { level: 2, name: "1 is read" });
  const all = (await screen.findByText("30 known, and not read")).closest("details")!;
  expect(all.open).toBe(false);
  await user.click(within(all).getByText("30 known, and not read"));
  expect(within(all).getAllByRole("listitem")).toHaveLength(30);
  expect(all.textContent!.match(/with a controller/g)).toHaveLength(1);
  expect(within(all).queryByRole("button")).toBeNull();
  const { violations } = await axe.run(document.body, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } });
  expect(violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([]);
});

test("one that hasn't answered the community string is known, and somebody can have it asked again", async () => {
  const user = userEvent.setup();
  const readGearOverV2c = vi.fn(async () => ({ reading: 1, notRead: [] }));
  const v2c = { address: "192.0.2.9", mac: "00:00:5e:00:53:09", routed: false, forAddress: false, answersV3: false, eye: { id: "e", name: "eye-office" }, logins: [{ id: "open", name: "Open" }], cannot: "", help: "" };
  const api = await withNetworks([{ list: listOf([one(9, "known", { name: "ap-9", v2c })]) }], { readGearOverV2c });
  renderSettings("/settings/switches", { api });
  const known = await screen.findByRole("region", { name: "1 known, and not read" });
  await user.click(within(known).getByRole("button", { name: "Try it again ap-9" }));
  expect(readGearOverV2c).toHaveBeenCalledTimes(1);
});

test("a device that its eye has only just got doesn't need a look", async () => {
  const [device] = await createSampleSettings().switches();
  const fresh = { ...device!, state: "waiting" as const, found: true, message: "eye-office has just begun to ask it.", needsPerson: false };
  const api = await withNetworks([{ list: listOf([one(1, "read", { record: { id: fresh.id, name: fresh.settings.name } }), one(2, "waits", { why: "nobody has asked it yet whether it answers over SNMPv3", needsPerson: false })]) }], { switches: async () => [fresh] });
  renderSettings("/settings/switches", { api });
  await screen.findByRole("heading", { level: 2, name: "2 are being looked at" });
  expect(screen.getByRole("region", { name: "2 are being looked at" }).textContent).toContain("eye-office has just begun to ask it.");
});

test("a network that nothing is a reason for any more says so, and can be edited", async () => {
  const api = await withNetworks([{ list: listOf([one(1, "alone", { why: "nothing new gets the login" })], { canRead: false, stopped: true, cannotRead: "what was set up by hand in this network isn't read any more, so nothing new gets its login. Edit the network to have gear looked for all the same" }) }]);
  renderSettings("/settings/switches", { api });
  await waitFor(() => expect(page()).toContain("so nothing new gets its login. Edit the network to have gear looked for all the same."));
  expect(page()!.match(/nothing new gets its login/g)).toHaveLength(1);
  expect(page()).not.toContain("Panoptes has looked for");
  expect(screen.getByRole("button", { name: "Edit 192.0.2.0/24" })).toBeTruthy();
});

test("a network's list is only asked for once it's open, however many there are", async () => {
  const user = userEvent.setup();
  const some = Array.from({ length: 250 }, (_, i) => ({ more: { id: `n${i}`, settings: { cidr: `10.${Math.floor(i / 200)}.${i % 200}.0/24`, spaceId: "s", siteId: "", loginIds: [], eyeIds: ["e"] } }, list: listOf([one(1, "read")]) }));
  const api = await withNetworks(some);
  const [gear, allGear] = [vi.fn(api.gear), vi.fn(api.allGear)];
  renderSettings("/settings/switches", { api: { ...api, gear, allGear } });
  await screen.findByRole("heading", { level: 2, name: "250 are read in 250 networks" }, { timeout: 20_000 });
  expect(gear).not.toHaveBeenCalled();
  expect(allGear).toHaveBeenCalledTimes(1);
  await user.click(document.querySelector<HTMLElement>(".net__line")!);
  await waitFor(() => expect(gear).toHaveBeenCalledTimes(1));
}, 60_000);

test("a failed refresh and a sixth network leave alone what somebody is typing", async () => {
  const user = userEvent.setup();
  const some = Array.from({ length: 6 }, () => ({ list: listOf([one(1, "read")]) }));
  const api = await withNetworks(some);
  const networks = await api.managementNetworks();
  const managementNetworks = vi.fn(async () => networks.slice(0, 5));
  const switches = vi.fn(api.switches);
  renderSettings("/settings/switches", { api: { ...api, managementNetworks, switches } });
  await user.click(await screen.findByRole("button", { name: "Edit 192.0.2.0/24" }));
  const network = await screen.findByLabelText<HTMLInputElement>("Network");
  await user.clear(network);
  await user.type(network, "192.0.2.0/25");
  managementNetworks.mockResolvedValue(networks);
  switches.mockRejectedValue(new ConnectError("unavailable", Code.InvalidArgument));
  await screen.findByRole("heading", { level: 2, name: /in 6 networks$/ }, { timeout: 16_000 });
  await screen.findByText(/^This may be out of date/, {}, { timeout: 16_000 });
  expect(network.isConnected).toBe(true);
  expect(network.value).toBe("192.0.2.0/25");
  expect(screen.getByRole("heading", { level: 2, name: /^6 are read/ })).toBeTruthy();
}, 45_000);

test("a network that somebody else has changed since isn't saved, and nothing that was typed is lost", async () => {
  const user = userEvent.setup();
  const updateManagementNetwork = vi.fn(async () => { throw new ConnectError("somebody has changed this since you opened it", Code.Aborted); });
  const api = await withNetworks([{ list: listOf([]), more: { revision: "first", sendsV2c: true, settings: { cidr: "192.0.2.0/24", spaceId: "s", siteId: "", loginIds: [], eyeIds: ["eye_eye-office"] } } }], { updateManagementNetwork });
  renderSettings("/settings/switches", { api });
  await user.click(await screen.findByRole("button", { name: "Edit 192.0.2.0/24" }));
  const network = await screen.findByLabelText<HTMLInputElement>("Network");
  await user.clear(network);
  await user.type(network, "192.0.2.0/25");
  await user.click(screen.getByRole("button", { name: "Save the network" }));
  expect((await screen.findByRole("alert")).textContent).toContain("This has changed since you opened it.");
  expect(updateManagementNetwork).toHaveBeenCalledWith("n0", expect.objectContaining({ cidr: "192.0.2.0/25" }), "first");
  expect(network.value).toBe("192.0.2.0/25");
});

test("the page has one button that stands out", async () => {
  renderSettings("/settings/switches", { api: await withNetworks([{ list: listOf([one(1, "read")]) }]) });
  await screen.findByRole("button", { name: /^Add a login/ });
  // The rule in parts/section.css outlines those of all sections below the page's own.
  const [own, ...others] = document.querySelectorAll(".section__add .button--quiet");
  expect(own!.textContent).toBe("Add networks");
  expect(others.map((b) => b.closest(".section--part"))).not.toContain(null);
  expect(others.map((b) => b.textContent)).toEqual(expect.arrayContaining(["Add a single one ", "Add a login "]));
});

test("whoever adds a network that's left alone hears that, and not that gear is looked for there", async () => {
  const user = userEvent.setup();
  const api = await withNetworks([{ list: listOf([]), more: { space: { id: "aspace_main", name: "main" }, settings: { cidr: "198.51.100.0/24", spaceId: "aspace_main", siteId: "", loginIds: [], eyeIds: ["e"] }, leftAloneAt: new Date() } }]);
  renderSettings("/settings/switches/find", { api });
  await user.type(await screen.findByLabelText(/^Others|^Networks/), "198.51.100.0/24");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toContain('198.51.100.0/24 is left alone. Choose "Look for gear here again" next to it.');
});

test("a router that fails in many networks is one that needs a look", async () => {
  const core = () => one(1, "refused", { record: { id: "core", name: "core" } });
  renderSettings("/settings/switches", { api: await withNetworks([{ list: listOf([core()]) }, { list: listOf([core()]) }, { list: listOf([core()]) }]) });
  await screen.findByRole("heading", { level: 2, name: "1 needs a look" });
});

test("having something tried again says that it's being looked at, wherever its line goes", async () => {
  const user = userEvent.setup();
  const readGear = vi.fn(async () => ({ reading: 1, changed: [] as Gear[] }));
  renderSettings("/settings/switches", { api: await withNetworks([{ list: listOf([one(1, "refused", { key: "k1", nextTry: new Date(Date.now() + 86_400_000), needsPerson: true })]) }], { readGear }) });
  await user.click(await screen.findByRole("button", { name: "Try it again sw-1" }));
  expect((await screen.findByText("sw-1 is being looked at.")).closest("[role=status]")).toBeTruthy();
});

test.each(["leaves it alone", "deletes it"])("a network that's being edited stays there when somebody else %s", async (what) => {
  const user = userEvent.setup();
  const api = await withNetworks([{ list: listOf([one(1, "read")]) }]);
  let theirs = false;
  const managementNetworks = async () => (theirs ? (what === "deletes it" ? [] : (await api.managementNetworks()).map((n) => ({ ...n, leftAloneAt: new Date() }))) : api.managementNetworks());
  const updateManagementNetwork = vi.fn<typeof api.updateManagementNetwork>().mockRejectedValue(new ConnectError("somebody has left this network alone; have Panoptes look for gear here again first", Code.FailedPrecondition));
  const page = renderSettings("/settings/switches", { api: { ...api, managementNetworks, updateManagementNetwork } });
  await user.click(await screen.findByRole("button", { name: "Edit 192.0.2.0/24" }));
  const network = await screen.findByLabelText<HTMLInputElement>("Network");
  await user.clear(network);
  await user.type(network, "192.0.2.0/25");
  theirs = true;
  await page.refresh();
  expect([network.isConnected, network.value]).toEqual([true, "192.0.2.0/25"]);
  await user.click(screen.getByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenCalled());
  if (what === "leaves it alone") await screen.findByText(/^Somebody has left this network alone/);
  // It's no change that can be overruled by pressing once more.
  expect(screen.queryByRole("button", { name: "Save mine anyway" })).toBeNull();
});

test("what's typed about a device stays when that device gets into another group of the list", async () => {
  const user = userEvent.setup();
  const list = listOf([one(1, "read"), one(2, "read")]);
  const api = await withNetworks([{ list }]);
  let now = list;
  const page = renderSettings("/settings/switches", { api: { ...api, gear: async () => now } });
  await user.click(await screen.findByRole("button", { name: "Details sw-1" }));
  const row = screen.getByRole("button", { name: "Details sw-1" }).closest("li")!;
  await user.click(await within(row).findByRole("button", { name: /^Edit / }));
  const name = await within(row).findByLabelText<HTMLInputElement>("Name");
  await user.clear(name);
  await user.type(name, "sw-typed");
  now = { ...list, all: [{ ...list.all[0]!, state: "refused", needsPerson: true }, list.all[1]!] };
  await page.refresh();
  expect([name.isConnected, name.value]).toEqual([true, "sw-typed"]);
  await user.click(within(row).getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.getByRole("region", { name: "1 refused the login" }).textContent).toContain("sw-1"));
});
