import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { GearList, SnmpCredentials } from "../data/types";
import { renderSettings } from "../testing";

const v3: SnmpCredentials = { version: "v3", user: "panoptes", auth: "sha256", authPassphrase: "first secret", priv: "aes128", privPassphrase: "second secret" };
const step = async (name: RegExp) => (await screen.findByRole("heading", { level: 2, name })).closest("li")!;

/** A network that's named, and whose gear nobody has looked at yet. */
async function named(byHand = false) {
  const api = createSampleSettings();
  const login = await api.createLogin("Office switches", v3);
  const network = await api.createManagementNetwork({ cidr: "192.0.2.0/24", spaceId: "", siteId: "", loginIds: [login.id], eyeIds: ["eye_eye-office"] });
  const readGear = vi.fn(api.readGear);
  // What somebody has set by hand has tests of its own, below.
  const gear: typeof api.gear = async (id) => {
    const list = await api.gear(id);
    return byHand ? list : { ...list, all: list.all.map((g) => ({ ...g, handOverKey: "" })) };
  };
  return { api: { ...api, readGear, gear }, readGear, network, login, at: `/settings/switches/find/${network.id}` };
}

test("three steps lead to the list, no network is chosen beforehand, and nothing is read before the press", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createSwitch = vi.fn(sample.createSwitch);
  const createManagementNetwork = vi.fn(sample.createManagementNetwork);
  renderSettings("/settings/switches/find", { api: { ...sample, createSwitch, createManagementNetwork } });
  const where = await step(/^Where are they managed/);
  const office = await within(where).findByRole("radio", { name: "192.0.2.0/24 in main" });
  expect(within(where).getAllByRole("radio").some((r) => (r as HTMLInputElement).checked)).toBe(false);
  await user.click(office);
  await user.click(within(where).getByRole("button", { name: "Choose this network" }));
  // The button is gone, so the next step has the focus.
  expect(document.activeElement?.textContent).toMatch(/^Which login do they take/);

  const login = await step(/^Which login do they take/);
  await user.selectOptions(within(login).getByLabelText("What are they?"), "Cisco, with IOS or IOS-XE");
  expect((within(login).getByRole("radio", { name: "SNMPv3" }) as HTMLInputElement).checked).toBe(true);
  await user.type(within(login).getByLabelText("What to call it here"), "Office switches");
  await user.clear(within(login).getByLabelText("User"));
  await user.type(within(login).getByLabelText("User"), "reader");
  await user.click(within(login).getByRole("button", { name: "Make both up" }));
  const secret = (within(login).getByLabelText("Passphrase for authentication") as HTMLInputElement).value;
  expect(secret).toMatch(/^(\w{5}-){3}\w{5}$/);
  expect(within(login).getByRole("group", { name: "What to enter on the switch" }).textContent).toContain(`snmp-server user reader PANOPTES v3 auth sha ${secret} priv`);
  expect(within(login).queryByText(/Better let Panoptes/)).toBeNull();
  expect((within(login).getByLabelText("Authentication") as HTMLSelectElement).value).toBe("sha1");
  expect(within(within(login).getByLabelText("Encryption")).queryByRole("option", { name: /^None/ })).toBeNull();
  await user.click(within(login).getByRole("checkbox", { name: /^eye-office at/ }));
  await user.click(within(login).getByRole("button", { name: "Look for gear there" }));

  await screen.findByText("These 8 were found");
  await waitFor(() => expect(document.activeElement?.textContent).toMatch(/^Which ones may be read/));
  expect(await screen.findByText(/^Added 192\.0\.2\.0\/24\./)).toBeTruthy();
  expect(createManagementNetwork).toHaveBeenCalledWith(expect.objectContaining({ cidr: "192.0.2.0/24", eyeIds: ["eye_eye-office"] }));
  expect(createSwitch).not.toHaveBeenCalled();
});

test.each(["office", "192.0.2.0", "10.0.0.0/8", "2001:db8::/64"])("%s isn't a network to go on with", async (cidr) => {
  const user = userEvent.setup();
  renderSettings("/settings/switches/find");
  await user.click(await screen.findByRole("radio", { name: "Another one" }));
  await user.type(screen.getByLabelText("Its addresses"), cidr);
  await user.click(screen.getByRole("button", { name: "Choose this network" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Enter an IPv4 network");
  expect(screen.queryByLabelText("What are they?")).toBeNull();
});

test("a passphrase of one's own gets a warning, and a short one takes a tick", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/switches/find");
  await user.click(await screen.findByRole("radio", { name: "192.0.2.0/24 in main" }));
  await user.click(screen.getByRole("button", { name: "Choose this network" }));
  await user.selectOptions(await screen.findByLabelText("What are they?"), "Something else");
  await user.type(screen.getByLabelText("Passphrase for authentication"), "only-twelve1");
  await screen.findByText(/Better let Panoptes make them up/);
  expect((screen.getByRole("checkbox", { name: /under 16 characters/ }) as HTMLInputElement).required).toBe(true);
  await user.type(screen.getByLabelText("Passphrase for authentication"), "-and-more");
  expect(screen.queryByRole("checkbox", { name: /under 16/ })).toBeNull();
  expect(screen.getByText(/Better let Panoptes make them up/)).toBeTruthy();
});

test("if only the network is refused, its login isn't made a second time", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createLogin = vi.fn(sample.createLogin);
  const createManagementNetwork = vi.fn(sample.createManagementNetwork).mockRejectedValueOnce(new ConnectError("eye-office doesn't get there", Code.InvalidArgument));
  renderSettings("/settings/switches/find", { api: { ...sample, createLogin, createManagementNetwork } });
  await user.click(await screen.findByRole("radio", { name: "192.0.2.0/24 in main" }));
  await user.click(screen.getByRole("button", { name: "Choose this network" }));
  await user.selectOptions(await screen.findByLabelText("What are they?"), "UniFi");
  await user.type(screen.getByLabelText("What to call it here"), "Office switches");
  await user.click(screen.getByRole("button", { name: "Make a password up" }));
  await user.click(screen.getByRole("checkbox", { name: /^eye-office at/ }));
  await user.click(screen.getByRole("button", { name: "Look for gear there" }));
  expect((await screen.findByRole("alert")).textContent).toContain("doesn't get there");
  expect((screen.getByRole("radio", { name: "Office switches" }) as HTMLInputElement).checked).toBe(true);
  await user.click(screen.getByRole("button", { name: "Look for gear there" }));
  await screen.findByText("These 8 were found");
  expect(createLogin).toHaveBeenCalledTimes(1);
});

test("only sure ones are ticked, what can't be read has no box, and what goes on by itself is said above the button", async () => {
  const user = userEvent.setup();
  const { api, at, readGear, network } = await named();
  renderSettings(at, { api });
  const sure = await screen.findByRole("group", { name: "Switches, routers and access points, 6" });
  const perhaps = screen.getByRole("group", { name: "Might be, 2" });
  const ticks = (of: HTMLElement) => within(of).getAllByRole("checkbox").map((c) => (c as HTMLInputElement).checked);
  expect(ticks(sure)).toEqual(Array(6).fill(true));
  expect(ticks(perhaps)).toEqual([false, false]);
  const notNow = screen.getByRole("region", { name: "Can't be read now" });
  expect(notNow.textContent).toContain("It hasn't answered over SNMPv3. Turn on SNMPv3 on the device");
  expect(notNow.textContent).toContain("Two devices have its address");
  expect(within(notNow).queryByRole("checkbox")).toBeNull();
  // Each says what speaks for it, whichever of the three protocols that was.
  for (const said of ["It says so over LLDP.", "It says so over CDP.", "It says so over EDP."]) expect(sure.textContent).toContain(said);
  // A name from the network is never more than text.
  expect(sure.querySelector("b")).toBeNull();
  expect(sure.textContent).toContain("<b>core</b>\\u202e");

  const button = screen.getByRole("button", { name: "Read these 6" });
  const then = screen.getByRole("heading", { name: "What this starts" });
  expect(then.compareDocumentPosition(button) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(then.parentElement!.textContent).toMatch(/tried with the login Office switches, encrypted, from eye-office.*hasn't answered yet is read by itself as soon as it does.*Can't be read now.*turns up later in 192\.0\.2\.0\/24.*isn't ticked stays out until you tick it.*take it out of service/s);

  // With none of them, the button says so.
  await user.click(screen.getByRole("button", { name: /^Untick all 6/ }));
  expect(screen.getByRole("button", { name: "Read none of these, only new gear" })).toBeTruthy();
  await user.click(screen.getByRole("button", { name: /^Tick all 6/ }));

  await user.click(within(sure).getByRole("checkbox", { name: /sw-rack-3/ }));
  await user.click(within(perhaps).getByRole("checkbox", { name: /192\.0\.2\.14/ }));
  await user.click(screen.getByRole("button", { name: "Read these 6" }));
  await waitFor(() => expect(readGear).toHaveBeenCalled());
  const [id, revision, choices, tryAgain] = readGear.mock.calls[0]!;
  expect([id, revision, tryAgain]).toEqual([network.id, "192.0.2.0/24", []]);
  // Everything that could be chosen is in it, so that nothing that wasn't ticked is read by itself later.
  const by = (read: boolean) => choices.filter((c) => c.read === read).map((c) => c.key).toSorted();
  expect(by(true)).toEqual(["key_c8", "key_cb", "key_d1", "key_d2", "key_d4", "key_d5"]);
  expect(by(false)).toEqual(["key_d3", "key_d6"]);
});

test("afterwards, each state says what's the matter and what helps", async () => {
  const user = userEvent.setup();
  const { api, at, readGear, login, network } = await named();
  renderSettings(at, { api });
  await user.click(await screen.findByRole("button", { name: "Read these 6" }));
  const refused = await screen.findByRole("region", { name: "1 refused the login" });
  expect(refused.textContent).toContain("It answers, and doesn't know the login. Enter the login's user there with the same passphrases");
  expect(refused.textContent).toContain("doesn't try again by itself");
  const unreachable = screen.getByRole("region", { name: "1 doesn't answer" });
  expect(unreachable.textContent).toMatch(/eye-office tried 192\.0\.2\.16 just now, and tries again in \d+ minutes/);
  const unclear = screen.getByRole("region", { name: "1 may be known already" });
  expect(within(unclear).getByRole("link", { name: "sw-office" }).getAttribute("href")).toBe("/device/dev_sw_office");
  expect(screen.getByRole("region", { name: "2 can't be read now" }).textContent).not.toContain("ap-stairs");
  expect(screen.getByRole("region", { name: "1 known, and not read" }).textContent).toMatch(/ap-stairs/);
  expect(screen.getByRole("region", { name: "4 are read" })).toBeTruthy();
  const left = screen.getByRole("region", { name: "2 left out" });
  expect(left.textContent).toContain("Somebody has left it out.");

  await user.click(within(unclear).getByRole("button", { name: /^It's a different device: read it/ }));
  expect(readGear).toHaveBeenLastCalledWith(network.id, "192.0.2.0/24", [{ key: "key_d5", read: true }], [], false, []);
  await waitFor(() => expect(screen.queryByRole("region", { name: "1 may be known already" })).toBeNull());

  const paused = screen.getByRole("region", { name: "The login is paused" });
  expect(paused.textContent).toContain("5 devices refused it within an hour. What's read already goes on.");
  await user.click(within(paused).getByRole("button", { name: "Try again Office switches" }));
  expect(readGear).toHaveBeenLastCalledWith(network.id, "192.0.2.0/24", [], [login.id], false, []);
  await waitFor(() => expect(screen.queryByRole("region", { name: "The login is paused" })).toBeNull());

  // What was left out stays so until a person says otherwise.
  await user.click(within(left).getByRole("button", { name: "Read it prn-copy-room" }));
  await screen.findByRole("region", { name: "1 left out" });
});

/** A network where the first press was, and something waits. */
async function later(change: (list: GearList) => GearList) {
  const all = await named();
  const list = change(await all.api.gear(all.network.id));
  return { ...all, list, api: { ...all.api, gear: vi.fn(async () => list) } };
}

/** So many access points that a controller manages. */
const managed = (l: GearList, n: number) => Array.from({ length: n }, (_, i) => ({ ...l.all.find((g) => g.state === "known")!, name: `ap-${i}`, addresses: [`198.51.100.${i}`] }));

test("access points that a controller manages haven't failed: the reason is said once, and they're folded away", async () => {
  const user = userEvent.setup();
  const { api, at } = await later((l) => ({ ...l, goesOn: { ...l.goesOn, since: new Date() }, all: [...l.all.filter((g) => g.state === "read"), ...managed(l, 30)] }));
  renderSettings(at, { api });
  const known = await screen.findByRole("region", { name: "30 known, and not read" });
  expect(known.querySelector(".entry__alarm")).toBeNull();
  expect(known.textContent!.match(/with a controller/g)).toHaveLength(1);
  expect(known.textContent).not.toMatch(/doesn't answer|turn on SNMPv3/i);
  const all = within(known).getByText("Show all 30").closest("details")!;
  expect(all.open).toBe(false);
  await user.click(within(known).getByText("Show all 30"));
  expect(all.open).toBe(true);
  expect(within(all).getAllByRole("listitem")).toHaveLength(30);
  expect(screen.queryByRole("region", { name: /can't be read now|answer/ })).toBeNull();
  const { violations } = await axe.run(document.body, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } });
  expect(violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([]);
});

test("whoever presses sees them too, because they're read as soon as they answer", async () => {
  const { api, at } = await later((l) => ({ ...l, all: managed(l, 2) }));
  renderSettings(at, { api });
  const notNow = await screen.findByRole("region", { name: "Can't be read now" });
  expect(notNow.textContent).toMatch(/Can't be read now, 2ap-0.*as is usual for an access point with a controller\..*ap-1/);
  expect(within(notNow).queryByRole("checkbox")).toBeNull();
  screen.getByRole("heading", { name: "2 haven't answered over SNMPv3" });
  cleanup();
  // A community string is offered for the switch then, and not for them.
  const more = await later((l) => ({ ...l, all: [...managed(l, 2), ...l.all.filter((g) => g.name === "sw-dock")] }));
  renderSettings(more.at, { api: more.api });
  await screen.findByRole("heading", { name: "One hasn't answered over SNMPv3" });
});

test("a later choice only sends what it's about", async () => {
  const user = userEvent.setup();
  const { api, at } = await later((l) => ({ ...l, goesOn: { ...l.goesOn, since: new Date() }, all: l.all.map((g) => (g.key === "key_d6" ? { ...g, state: "left" as const } : g)) }));
  const readGear = vi.fn(async () => ({ reading: 1, changed: [] }));
  renderSettings(at, { api: { ...api, readGear } });
  await user.click(await screen.findByRole("button", { name: "Choose which to read" }));
  expect((await screen.findByRole("group", { name: "Might be, 2" })).textContent).toContain("Only its maker says that it's network gear.");
  await user.click(screen.getByRole("button", { name: "Untick all 6 under Switches, routers and access points" }));
  expect(screen.getByRole("button", { name: "Leave these 7 out" })).toBeTruthy();
  await user.click(screen.getByRole("checkbox", { name: /sw-lab/ }));
  await user.click(screen.getByRole("button", { name: "Read this one" }));
  const choices = (readGear.mock.calls as unknown as [string, string, { key: string; read: boolean }[]][])[0]![2];
  expect(choices.filter((c) => c.read)).toEqual([{ key: "key_c8", read: true }]);
  expect(choices.map((c) => c.key)).not.toContain("key_d6");
});

test("one with an excluded address is left alone, and read only if somebody ticks it", async () => {
  const user = userEvent.setup();
  const excluded = { state: "alone" as const, group: "maybe" as const, ticked: false, why: "one of its addresses, 192.0.2.33, is excluded", help: "tick it to have it read all the same" };
  const { api, at } = await later((l) => ({ ...l, all: l.all.map((g) => (g.key === "key_c8" ? { ...g, ...excluded } : g)) }));
  const readGear = vi.fn(async (..._: Parameters<typeof api.readGear>) => ({ reading: 6, changed: [] }));
  renderSettings(at, { api: { ...api, readGear } });
  const alone = await screen.findByRole("group", { name: "Excluded, 1" });
  expect(alone.textContent).toContain("One of its addresses, 192.0.2.33, is excluded. Tick it to have it read all the same.");
  const box = within(alone).getByRole("checkbox") as HTMLInputElement;
  expect(box.checked).toBe(false);
  await user.click(box);
  await user.click(screen.getByRole("button", { name: "Read these 6" }));
  expect(readGear.mock.calls[0]![2]).toContainEqual({ key: "key_c8", read: true });
});

test("what turns up while somebody reads the list isn't slipped in", async () => {
  const user = userEvent.setup();
  const { api, at, network } = await named();
  const full = await api.gear(network.id);
  let now: GearList = { ...full, all: full.all.filter((g) => g.name !== "sw-lab") };
  renderSettings(at, { api: { ...api, gear: async () => now } });
  await screen.findByRole("button", { name: "Read these 5" });
  now = full;
  // The page asks again every ten seconds.
  await screen.findByText(/^1 more device turned up since you opened this\./, {}, { timeout: 14_000 });
  expect(screen.getByRole("button", { name: "Read these 5" })).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Show the list as it is now" }));
  await screen.findByRole("button", { name: "Read these 6" });
}, 20_000);

test("what somebody else has left out meanwhile is news, and own ticks stay in the newer list", async () => {
  const user = userEvent.setup();
  const { api, at, network } = await named();
  const full = await api.gear(network.id);
  let now = full;
  const readGear = vi.fn(async (..._: Parameters<typeof api.readGear>) => ({ reading: 1, changed: [] }));
  renderSettings(at, { api: { ...api, readGear, gear: async () => now } });
  await user.click(await screen.findByRole("checkbox", { name: /prn-copy-room/ }));
  await user.click(screen.getByRole("checkbox", { name: /192\.0\.2\.14/ }));
  await user.click(screen.getByRole("checkbox", { name: /sw-lab/ }));
  // Only the state differs: the server's key for it can be the same.
  now = { ...full, all: full.all.map((g) => (g.name === "prn-copy-room" ? { ...g, state: "left" as const } : g)) };
  await screen.findByText(/^Something has changed since you opened this/, {}, { timeout: 14_000 });
  await user.click(screen.getByRole("button", { name: "Show the list as it is now" }));
  const checked = (name: RegExp) => (screen.getByRole("checkbox", { name }) as HTMLInputElement).checked;
  expect([checked(/prn-copy-room/), checked(/192\.0\.2\.14/), checked(/sw-lab/), checked(/sw-rack-3/)]).toEqual([false, true, false, true]);
  await user.click(screen.getByRole("button", { name: "Read these 6" }));
  expect(readGear.mock.calls[0]![2].find((c) => c.key === "key_d6")).toEqual({ key: "key_d6", read: false });
}, 20_000);

test("a press somewhere else is news, too", async () => {
  const { api, at, network } = await named();
  let now = await api.gear(network.id);
  renderSettings(at, { api: { ...api, gear: async () => now } });
  await screen.findByRole("button", { name: "Read these 6" });
  now = { ...now, goesOn: { ...now.goesOn, since: new Date() } };
  await screen.findByText(/^Something has changed since you opened this/, {}, { timeout: 14_000 });
}, 20_000);

test("the logins are named in the order in which they're tried, and only those that are", async () => {
  const { api, at } = await later((l) => ({ ...l, goesOn: { ...l.goesOn, logins: [{ id: "b", name: "Second floor" }, { id: "a", name: "Attic" }] } }));
  renderSettings(at, { api });
  const starts = await screen.findByRole("region", { name: "What this starts" });
  expect(starts.textContent).toContain("Each one that you've ticked is tried with the logins Second floor, then Attic, until one works, encrypted, from eye-office.");
  expect(starts.textContent).not.toContain("Office switches");
});

test("on a first press after a change, what didn't work before is on the page and is said to be left out", async () => {
  const user = userEvent.setup();
  const { api, at } = await later((l) => ({
    ...l,
    goesOn: { ...l.goesOn, eyes: [...l.goesOn.eyes, { id: "e2", name: "eye-attic" }] },
    all: l.all.map((g) => (g.key === "key_d2" ? { ...g, state: "refused" as const, ticked: false, why: "it has turned down every login" } : g.key === "key_d5" ? { ...g, state: "unclear" as const, ticked: false } : g)),
  }));
  const readGear = vi.fn(async (..._: Parameters<typeof api.readGear>) => ({ reading: 5, changed: [] }));
  renderSettings(at, { api: { ...api, readGear } });
  const failed = await screen.findByRole("group", { name: "Didn't work before, 2" });
  expect(failed.textContent).toContain("It has turned down every login.");
  expect(screen.getByRole("group", { name: "Switches, routers and access points, 4" })).toBeTruthy();
  expect(screen.getByRole("region", { name: "What this starts" }).textContent).toContain("from eye-office or eye-attic.");
  await user.click(within(failed).getByRole("checkbox", { name: /sw-rack-2/ }));
  await user.click(screen.getByRole("button", { name: "Read these 5" }));
  const choices = readGear.mock.calls[0]![2];
  expect(choices).toContainEqual({ key: "key_d2", read: true });
  expect(choices).toContainEqual({ key: "key_d5", read: false });
  // Each that's sent has a box on the page.
  expect(choices).toHaveLength(8);
});

test("a long list says first what the button starts, and a reason is there whenever the server has one", async () => {
  const { api, at } = await later((l) => ({
    ...l,
    more: 300,
    all: [...l.all, ...Array.from({ length: 200 }, (_, i) => ({ ...l.all.find((g) => g.name === "sw-lab")!, key: `k${i}`, name: `sw-many-${i}`, addresses: [`198.51.100.${i}`], marks: [], why: i === 0 ? "it shows a MAC address of sw-lab" : "" }))],
  }));
  renderSettings(at, { api });
  const starts = await screen.findByRole("region", { name: "What this starts" });
  const sure = screen.getByRole("group", { name: "Switches, routers and access points, 206" });
  expect(starts.compareDocumentPosition(sure) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(sure.textContent).toContain("It shows a MAC address of sw-lab.");
  expect(screen.getByText("300 more don't fit in this list. Add smaller networks to see them.")).toBeTruthy();
}, 20_000);

test("one that isn't as it was shown isn't read, and that's said", async () => {
  const user = userEvent.setup();
  const { api, at, network } = await named();
  const [rack] = (await api.gear(network.id)).all.filter((g) => g.name === "sw-rack-2");
  // By the time that the answer is there, the list says that there was a press. It mustn't take the news away.
  renderSettings(at, { api: { ...api, readGear: async (...asked) => ({ ...(await api.readGear(...asked)), changed: [rack!] }) } });
  await user.click(await screen.findByRole("button", { name: "Read these 6" }));
  await screen.findByText(/isn't as it was in the list any more, so it isn't read/);
  await user.click(screen.getByRole("button", { name: "Leave it for now" }));
  await screen.findByRole("region", { name: "1 refused the login" });
});

test("a login that can be guessed takes a tick, wherever it's sent", async () => {
  const user = userEvent.setup();
  const { api, at, login } = await later((l) => ({ ...l, shortLogins: l.goesOn.logins, all: l.all.map((g) => (g.key === "key_d2" ? { ...g, state: "refused" as const, ticked: false } : g)) }));
  const readGear = vi.fn(async (..._: Parameters<typeof api.readGear>) => ({ reading: 1, changed: [] }));
  renderSettings(at, { api: { ...api, readGear } });
  const box = await screen.findByRole("checkbox", { name: "I know that a passphrase under 16 characters can be guessed" });
  expect((box as HTMLInputElement).required).toBe(true);
  expect(box.closest("form")!.textContent).toContain(`The login ${login.name} has a passphrase under 16 characters.`);
  await user.click(box);
  await user.click(screen.getByRole("button", { name: "Read these 5" }));
  expect(readGear.mock.calls[0]![4]).toBe(true);
  // One of them by itself takes it as well.
  const refused = await screen.findByRole("region", { name: "1 refused the login" });
  await user.click(within(refused).getByRole("button", { name: "Try again sw-rack-2" }));
  expect(readGear).toHaveBeenCalledTimes(1);
  await user.click(within(refused).getByRole("checkbox", { name: "I know that a passphrase under 16 characters can be guessed" }));
  await user.click(within(refused).getByRole("button", { name: "Try again" }));
  expect(readGear.mock.calls[1]!.slice(2)).toEqual([[{ key: "key_d2", read: true }], [], true, []]);
});

test("those that were set by hand are looked after with the same press", async () => {
  const user = userEvent.setup();
  const { api, at, readGear } = await named(true);
  renderSettings(at, { api });
  const own = await screen.findByRole("group", { name: "Let Panoptes look after this one" });
  // An eye that's only off keeps its devices, and nothing goes out of service by itself yet.
  expect(screen.getByRole("main").textContent).not.toMatch(/7 days|goes out of service|gone out of service|another eye if/);
  expect((within(own).getByRole("checkbox", { name: /sw-office/ }) as HTMLInputElement).checked).toBe(true);
  expect(own.textContent).toContain("Reading doesn't stop for it. It goes on with the login that it has. Meanwhile, it's tried with the login Office switches. If that's refused, nothing changes");
  await user.click(screen.getByRole("button", { name: "Read these 6, and look after the other one" }));
  await waitFor(() => expect(readGear).toHaveBeenCalledTimes(1));
  expect(readGear.mock.calls[0]![5]).toEqual(["hand_switch_office"]);
  const read = await screen.findByRole("region", { name: /are read$/ });
  expect(read.textContent).toContain("It goes on being read with its own login until the network's has worked.");
  expect(screen.queryByRole("region", { name: "Set up by hand" })).toBeNull();
});

test("a network where all was set by hand starts with that, and not with nothing", async () => {
  const user = userEvent.setup();
  const { api, at, network } = await named(true);
  const full = await api.gear(network.id);
  const [office] = full.all.filter((g) => g.state === "read");
  const six = Array.from({ length: 6 }, (_, i) => ({ ...office!, name: `sw-${i}`, addresses: [`192.0.2.${i + 1}`], record: { id: `r${i}`, name: `sw-${i}` }, handOverKey: `h${i}` }));
  // Its login isn't sent now. It still has one place in the list, and not another one among those that can't be read.
  Object.assign(six[5]!, { state: "alone", why: "two devices have its address" });
  const odd = { ...office!, name: "sw-odd", addresses: ["192.0.2.9"], record: { id: "odd", name: "sw-odd" }, handOverKey: "", handOverProblem: "it's read at port 1161" };
  const readGear = vi.fn(async (..._: Parameters<typeof api.readGear>) => ({ reading: 0, changed: [] }));
  const now = { ...api, readGear, gear: async () => ({ ...full, all: [...six, odd] }) };
  renderSettings(at, { api: now });
  await user.click(await screen.findByRole("checkbox", { name: /sw-3/ }));
  expect(screen.queryByText("Nothing was found yet")).toBeNull();
  expect(screen.getByRole("region", { name: "Set up by hand, and stays so" }).textContent).toContain("sw-odd192.0.2.9");
  expect(screen.getByRole("region", { name: "Set up by hand, and stays so" }).textContent).toContain("It's read at port 1161.");
  expect(screen.queryByRole("region", { name: "Can't be read now" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Let Panoptes look after these 5" }));
  expect(readGear.mock.calls[0]!.slice(2)).toEqual([[], [], false, ["h0", "h1", "h2", "h4", "h5"]]);
});

test("two that somebody has made one, and that both answer, say so, and where it's undone", async () => {
  const { api, at } = await later((l) => ({
    ...l,
    goesOn: { ...l.goesOn, since: new Date() },
    all: l.all.filter((g) => g.state === "read").map((g) => ({ ...g, bothAnswer: true, why: "somebody has made it one with another one", looksLike: { id: "dev_x", name: "sw-old\u202e" } })),
  }));
  renderSettings(at, { api });
  const read = await screen.findByRole("region", { name: "1 is read" });
  expect(read.textContent).toContain("Somebody has made it one with another one.");
  expect(read.textContent).not.toContain("It may be");
  expect(within(read).getByRole("link", { name: /^Undo it on the page of sw-old/ }).getAttribute("href")).toBe("/device/dev_x");
});

test("if somebody has changed the network meanwhile, that's said where the button was", async () => {
  const user = userEvent.setup();
  const { api, at } = await named();
  renderSettings(at, { api: { ...api, readGear: () => Promise.reject(new ConnectError("the network was changed", Code.Aborted)) } });
  await user.click(await screen.findByRole("button", { name: "Read these 6" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/the network was changed/i);
});

test("after somebody else's press, trying one again works at the second go", async () => {
  const user = userEvent.setup();
  let revision = "1";
  const { api, at, list } = await later((l) => ({ ...l, goesOn: { ...l.goesOn, since: new Date() }, all: l.all.map((g) => (g.key === "key_d2" ? { ...g, state: "refused" as const } : g)) }));
  const readGear = vi.fn(async (_: string, asked: string) => {
    if (asked !== revision) throw new ConnectError("look at the list again", Code.Aborted);
    return { reading: 1, changed: [] };
  });
  renderSettings(at, { api: { ...api, readGear, gear: async () => ({ ...list, revision }) } });
  const again = async () => user.click(await screen.findByRole("button", { name: "Try again sw-rack-2" }));
  await screen.findByRole("region", { name: "1 refused the login" });
  revision = "2";
  await again();
  await waitFor(() => expect(readGear).toHaveBeenLastCalledWith(expect.anything(), "1", expect.anything(), [], false, []));
  await waitFor(async () => {
    await again();
    expect(readGear.mock.calls.at(-1)![1]).toBe("2");
  });
});

test("with nothing found, one can still say that what turns up is read", async () => {
  const user = userEvent.setup();
  const { api, at, network } = await later((l) => ({ ...l, all: [] }));
  const readGear = vi.fn(async () => ({ reading: 0, changed: [] }));
  renderSettings(at, { api: { ...api, readGear } });
  await screen.findByText("Nothing was found yet");
  await user.click(screen.getByRole("button", { name: "Read only new gear" }));
  expect(readGear).toHaveBeenCalledWith(network.id, "192.0.2.0/24", [], [], false, []);
});

test("as long as the server doesn't read any, the list says so and has no press", async () => {
  const { api, at } = await later((l) => ({ ...l, canRead: false, cannotRead: "Panoptes only lists gear for now" }));
  renderSettings(at, { api });
  await screen.findByText("Panoptes only lists gear for now.");
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(screen.queryByRole("button", { name: /^Read|^Choose/ })).toBeNull();
  expect(screen.getByRole("button", { name: "Add sw-lab" })).toBeTruthy();
});

test("an alert leads to the list of its network, or says kindly that it's gone", async () => {
  const { api, network } = await named();
  renderSettings(`/settings/switches?gear=${network.id}`, { api });
  await screen.findByRole("heading", { level: 1, name: "Gear in 192.0.2.0/24" });
  await screen.findByText("These 8 were found");
  cleanup();
  renderSettings("/settings/switches?gear=gone%2F1", { api });
  await screen.findByText("This network isn't here any more");
  expect(screen.getByRole("link", { name: "Look at the list" }).getAttribute("href")).toBe("/settings/switches");
  expect(screen.queryByRole("heading", { name: "Add a network" })).toBeNull();
});

test("the list of gear leads to the press, and says that nothing gets the login before", async () => {
  const { api, at } = await named();
  renderSettings("/settings/switches", { api });
  const entry = (await screen.findByRole("heading", { name: "192.0.2.0/24" })).closest("li")!;
  expect((await within(entry).findByRole("link", { name: "Choose which to read in 192.0.2.0/24" })).getAttribute("href")).toBe(at);
  expect(entry.textContent).toContain("nothing gets the login before you say so");
  expect(screen.getByRole("link", { name: "Add a network" }).getAttribute("href")).toBe("/settings/switches/find");
});

test("every step can be used with the keyboard, and axe has nothing to say", async () => {
  const user = userEvent.setup();
  const { api, at } = await named();
  const wrong = async () => (await axe.run(document.body, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } })).violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`);
  renderSettings(at, { api });
  const box = await screen.findByRole("checkbox", { name: /sw-lab/ });
  expect(await wrong()).toEqual([]);
  box.focus();
  await user.keyboard(" ");
  screen.getByRole("button", { name: "Read these 5" }).focus();
  await user.keyboard("{Enter}");
  await screen.findByRole("region", { name: "1 refused the login" });
  expect(await wrong()).toEqual([]);
  cleanup();
  renderSettings("/settings/switches/find");
  await screen.findByRole("radio", { name: "192.0.2.0/24 in main" });
  expect(await wrong()).toEqual([]);
});
