import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { GearList, SnmpCredentials } from "../data/types";
import { renderSettings } from "../testing";

const old: SnmpCredentials = { version: "v2c", community: "first secret", byVrf: {} };
const v3: SnmpCredentials = { version: "v3", user: "panoptes", auth: "sha256", authPassphrase: "first secret", priv: "aes128", privPassphrase: "second secret" };

/** A network with these logins. In 198.51.100.0/24, nothing can do better than SNMPv2c. */
async function named(cidr = "198.51.100.0/24", logins: [string, SnmpCredentials][] = [["Old switches", old]]) {
  const api = createSampleSettings();
  const loginIds: string[] = [];
  for (const [name, access] of logins) loginIds.push((await api.createLogin(name, access)).id);
  const network = await api.createManagementNetwork({ cidr, spaceId: "", siteId: "", loginIds, eyeIds: ["eye_eye-warehouse"] });
  const readGearOverV2c = vi.fn(api.readGearOverV2c);
  return { api: { ...api, readGearOverV2c }, readGearOverV2c, network, loginIds, at: `/settings/switches/find/${network.id}` };
}

const know = () => screen.findByRole("region", { name: "What you should know" });

test("a hundred that only take SNMPv2c are one decision, and what it gives away is said once for each kind", async () => {
  const user = userEvent.setup();
  const { api, at, readGearOverV2c, network, loginIds } = await named();
  renderSettings(at, { api });
  await screen.findByText("107 devices can be read over SNMPv2c");
  // Without a login for SNMPv3, there's no press for that. Nothing goes on by itself either.
  expect(screen.queryByText("From then on")).toBeNull();
  const said = (await know()).textContent;
  expect(said).toContain("SNMPv2c isn't encrypted");
  expect(said).toContain("84 of them: checked each time. eye-warehouse looks right before it sends whether the address still has the MAC address");
  expect(said).toContain("12 of them: behind a router. The eye can't check who's there. Whoever takes one of the addresses can get the community string until the router has been read again, which mostly takes a few minutes.");
  expect(said).toContain("4 of them: nobody can tell who it is. Nobody sees the MAC addresses of these devices, so the login goes to whoever has their addresses.");
  expect(said).toContain("Nothing new gets it by itself.");
  // The button is always in view within its form. So what it gives away has to come before that.
  const form = screen.getByRole("button", { name: /^Read these 100/ }).closest("form")!;
  expect(form.contains(await know())).toBe(false);
  expect((await know()).compareDocumentPosition(form) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  // A maker alone isn't enough: a camera would get the community string.
  expect(within(screen.getByRole("group", { name: "Might be, 2" })).getAllByRole("checkbox").some((c) => (c as HTMLInputElement).checked)).toBe(false);

  // Neither is being there: a computer would get it too.
  const unknown = screen.getByRole("group", { name: "Nothing says what these are, 5" });
  expect(unknown.textContent).toContain("Computers and printers can be too, and would get the community string.");
  expect(within(unknown).getAllByRole("checkbox").some((c) => (c as HTMLInputElement).checked)).toBe(false);

  await user.click(within(await know()).getByRole("button", { name: /^Leave these 12 out: sw-yard-01, sw-yard-02, sw-yard-03 and 9 more/ }));
  expect((await know()).textContent).not.toContain("behind a router");
  await user.click(screen.getByRole("checkbox", { name: /sw-f1-01/ }));
  expect(readGearOverV2c).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Read these 87 over SNMPv2c" }));
  await waitFor(() => expect(readGearOverV2c).toHaveBeenCalledTimes(1));
  const [id, revision, login, read, leave] = readGearOverV2c.mock.calls[0]!;
  expect(revision).toBe("198.51.100.0/24");
  expect([id, login]).toEqual([network.id, loginIds[0]]);
  expect(read).toHaveLength(87);
  expect(read).toContainEqual({ address: "198.51.100.140", mac: "", eyeId: network.eyes[0]!.id, routed: true });
  expect(leave).toHaveLength(20);
  expect(leave).toContainEqual({ address: "198.51.100.20", mac: "00:00:5e:00:53:14", eyeId: network.eyes[0]!.id, routed: false });
});

test("one that has changed holds nobody up, and says why it isn't read", async () => {
  const user = userEvent.setup();
  const { api, at } = await named();
  renderSettings(at, { api });
  await user.click(await screen.findByRole("button", { name: "Read these 100 over SNMPv2c" }));
  const status = await screen.findByText("99 devices are read from now on, and 1 device isn't as you chose.");
  // That's what this press did, so it isn't news.
  expect(screen.queryByText(/changed since you opened this/)).toBeNull();
  const result = status.closest(".stack")!;
  expect(result.textContent).toContain("sw-f3-07198.51.100.50Another device has its address now");
  await user.click(screen.getByRole("button", { name: "See how they're doing" }));
  await screen.findByText("101 are read");
  // It's still there to choose, and those that were left out are too, but nobody has ticked them.
  await user.click(screen.getAllByRole("button", { name: "Choose which to read" })[0]!);
  await screen.findByText("8 devices can be read over SNMPv2c");
  expect(screen.getByRole("checkbox", { name: /cam-dock/ }).closest("label")!.textContent).toContain("You left it out before.");
  expect(screen.getByRole("button", { name: "Read this one over SNMPv2c" })).toBeTruthy();
});

test("one device alone is told in the words that were decided", async () => {
  const { api, at } = await named();
  const only = (name: string) => async (id: string) => {
    const list = await api.gear(id);
    return { ...list, all: list.all.filter((g) => g.name === name) };
  };
  renderSettings(at, { api: { ...api, gear: only("ap-gate-1") } });
  expect((await know()).textContent).toContain("Nobody sees this device's MAC address, so the login goes to whoever has this address. Once nothing has answered there for a week, it stops");
});

test("with two community strings, somebody says which one they take", async () => {
  const user = userEvent.setup();
  const { api, at, readGearOverV2c, loginIds } = await named("198.51.100.0/24", [["Old switches", old], ["Older ones", { ...old, community: "other" }]]);
  renderSettings(at, { api });
  const choice = await screen.findByRole("radio", { name: "Older ones" });
  expect((choice as HTMLInputElement).required).toBe(true);
  expect(within(choice.closest("fieldset")!).getAllByRole("radio").some((r) => (r as HTMLInputElement).checked)).toBe(false);
  await user.click(choice);
  await user.click(screen.getByRole("button", { name: /^Read these 100/ }));
  await waitFor(() => expect(readGearOverV2c.mock.calls[0]?.[2]).toBe(loginIds[1]));
});

test("with both kinds of login, they're two decisions, and nobody is asked with less than they can do", async () => {
  const user = userEvent.setup();
  const { api, at, readGearOverV2c } = await named("192.0.2.0/24", [["Office switches", v3], ["Old switches", old]]);
  renderSettings(at, { api });
  await screen.findByRole("button", { name: "Read these 6, and look after the other one" });
  await screen.findByText("One device can be read over SNMPv2c");
  const group = () => screen.getAllByRole("group", { name: /^Switches, routers and access points/ }).at(-1)!;
  expect(group().textContent).toContain("sw-dock");
  // Why it can't be read is said for both ways.
  expect(screen.getByRole("region", { name: "Can't be read now" }).textContent).toContain("Over SNMPv2c, it can't be read either");
  await user.click(screen.getByRole("button", { name: "Read these 6, and look after the other one" }));
  // The first is done, and the second is still to be decided. Those that got nowhere with the encrypted login are there too, unticked.
  await waitFor(() => expect(screen.queryByRole("button", { name: "Read these 6, and look after the other one" })).toBeNull());
  await screen.findByText("3 devices can be read over SNMPv2c");
  expect((screen.getByRole("checkbox", { name: /ap-east/ }) as HTMLInputElement).checked).toBe(false);
  const refused = screen.getByRole("checkbox", { name: /sw-rack-2/ });
  expect((refused as HTMLInputElement).checked).toBe(false);
  expect(refused.closest("label")!.textContent).toContain("It may take SNMPv3, which is better.");
  await user.click(screen.getByRole("button", { name: "Read this one over SNMPv2c" }));
  // Not ticking those here isn't giving up on them: they can still be tried again with the encrypted one.
  const still = await screen.findByRole("region", { name: "1 refused the login" });
  expect(within(still).getByRole("button", { name: "Try again sw-rack-2" })).toBeTruthy();
  expect(readGearOverV2c.mock.calls[0]!.slice(3)).toEqual([[expect.objectContaining({ address: "192.0.2.19", mac: "00:00:5e:00:53:d7", routed: false })], []]);
});

test("a network without a community string offers one, if many haven't answered", async () => {
  const user = userEvent.setup();
  const { api, at } = await named("198.51.100.0/24", [["Office switches", v3]]);
  renderSettings(at, { api });
  const offer = await screen.findByRole("region", { name: "103 haven't answered over SNMPv3" });
  await user.click(within(offer).getByRole("button", { name: "Add a community string" }));
  await user.type(within(offer).getByLabelText("What to call it here"), "Older switches");
  await user.type(within(offer).getByLabelText("Community string"), "readonly");
  await user.click(within(offer).getAllByRole("button", { name: "Add the community string" }).at(-1)!);
  await waitFor(async () => expect((await api.managementNetworks())[0]!.logins.map((l) => l.name)).toEqual(["Office switches", "Older switches"]));
  // The list that somebody is reading stays as it is, and what's new is offered where they are.
  const more = await screen.findByRole("region", { name: "107 devices can be read over SNMPv2c" });
  expect(screen.queryByRole("region", { name: "What you should know" })).toBeNull();
  await user.click(within(more).getByRole("button", { name: "Choose which to read" }));
  await know();
  expect(screen.queryByRole("region", { name: /can be read over SNMPv2c$/ })).toBeNull();
});

test("the network's login can be a community string, and it says what that means", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createLogin = vi.fn(sample.createLogin);
  renderSettings("/settings/switches/find", { api: { ...sample, createLogin } });
  await user.click(await screen.findByRole("radio", { name: "198.51.100.0/24 in main" }));
  await user.click(screen.getByRole("button", { name: "Choose this network" }));
  await user.selectOptions(await screen.findByLabelText("What are they?"), "Cisco, with IOS or IOS-XE");
  await user.click(screen.getByRole("radio", { name: "SNMPv2c" }));
  expect(screen.getByText(/nobody gets it before you've chosen them, and nothing new gets it by itself/)).toBeTruthy();
  // The commands are for SNMPv3.
  expect(screen.queryByRole("group", { name: "What to enter on the switch" })).toBeNull();
  await user.type(screen.getByLabelText("What to call it here"), "Old switches");
  await user.type(screen.getByLabelText("Community string"), "readonly");
  await user.click(screen.getByRole("checkbox", { name: /^eye-warehouse at/ }));
  await user.click(screen.getByRole("button", { name: "Look for gear there" }));
  await screen.findByText("107 devices can be read over SNMPv2c");
  expect(createLogin).toHaveBeenCalledWith("Old switches", { version: "v2c", community: "readonly", byVrf: {} });
});

test("it works with the keyboard, and axe has nothing to say", async () => {
  const user = userEvent.setup();
  const { api, at, readGearOverV2c } = await named("192.0.2.0/24");
  renderSettings(at, { api });
  const leave = await screen.findByRole("checkbox", { name: /sw-dock/ });
  leave.focus();
  await user.keyboard(" ");
  const { violations } = await axe.run(document.body, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } });
  expect(violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([]);
  screen.getByRole("button", { name: /^Read these/ }).focus();
  await user.keyboard("{Enter}");
  await waitFor(() => expect(readGearOverV2c).toHaveBeenCalled());
});

test("what's in the way of seeing gear at all is said, as the server says it", async () => {
  const { api, at } = await named();
  renderSettings(at, { api: { ...api, gear: async (id) => ({ ...(await api.gear(id)), seesLittle: "no eye scans this network, so gear that's silent isn't seen" }) } });
  await screen.findByText("No eye scans this network, so gear that's silent isn't seen.");
});

test("a newer list is said once, wherever the first press is, and what speaks EDP is ticked", async () => {
  const user = userEvent.setup();
  for (const logins of [[["Old switches", old]], [["Office switches", v3], ["Old switches", old]]] as [string, SnmpCredentials][][]) {
    const { api, at, network } = await named("198.51.100.0/24", logins);
    const all = await api.gear(network.id);
    const full: GearList = { ...all, all: all.all.filter((g) => /^sw-f1-0[12]$/.test(g.name)).map((g) => ({ ...g, marks: ["edp"] })) };
    let now: GearList = { ...full, all: full.all.slice(0, 1) };
    renderSettings(at, { api: { ...api, gear: async () => now } });
    expect((await screen.findByRole("checkbox", { name: /sw-f1-01/ }) as HTMLInputElement).checked).toBe(true);
    now = full;
    await screen.findByText(/^1 more device turned up since you opened this\./, {}, { timeout: 14_000 });
    await user.click(screen.getByRole("button", { name: "Show the list as it is now" }));
    await screen.findByRole("button", { name: "Read these 2 over SNMPv2c" });
    expect(screen.queryByText(/turned up since/)).toBeNull();
    cleanup();
  }
}, 40_000);

test("one that hasn't answered the community string is known, and somebody can still have it asked again", async () => {
  const user = userEvent.setup();
  const { api, at, network } = await named();
  const found = await api.gear(network.id);
  const ap = { ...found.all.find((g) => g.name === "ap-gate-1")!, state: "known" as const, why: "w", triedBy: network.eyes[0], triedAddress: "198.51.100.140", triedAt: new Date(), nextTry: new Date(Date.now() + 86_400_000) };
  // Without a login for SNMPv3 as well, the page would begin with the choice.
  const list: GearList = { ...found, canRead: true, goesOn: { ...found.goesOn, since: new Date() }, all: [ap, ...found.all.filter((g) => g.name === "sw-f1-01")] };
  renderSettings(at, { api: { ...api, gear: async () => list } });
  const known = await screen.findByRole("region", { name: "1 known, and not read" });
  expect(known.textContent).toMatch(/eye-warehouse tried 198\.51\.100\.140 just now, and tries again/);
  expect(screen.queryByRole("region", { name: /doesn't answer/ })).toBeNull();
  await user.click(within(known).getByRole("button", { name: "Choose which to read" }));
  expect(((await screen.findByRole("checkbox", { name: /ap-gate-1/ })) as HTMLInputElement).checked).toBe(false);
});
