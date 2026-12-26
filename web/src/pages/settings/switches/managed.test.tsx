import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { Gear, GearList, SettingsApi, SnmpAccess } from "../data/types";
import { renderSettings } from "../testing";

const entry = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;
const v3: SnmpAccess = { version: "v3", user: "panoptes", auth: "sha256", authPassphrase: "first secret", priv: "aes128", privPassphrase: "second secret" };

const list = (all: Gear[], more = 0): GearList => ({ all, more, canRead: false, cannotRead: "", revision: "1", goesOn: { logins: [], eyes: [] }, paused: [], shortLogins: [], seesLittle: "" });

/** A network that's named already, with a login of its own. */
async function named(change: Partial<SettingsApi> = {}) {
  const sample = createSampleSettings();
  const login = await sample.createLogin("Office switches", v3 as never);
  await sample.createManagementNetwork({ cidr: "192.0.2.0/24", spaceId: "", siteId: "", loginIds: [login.id], eyeIds: ["eye_eye-office"] });
  const createSwitch = vi.fn(sample.createSwitch);
  // As long as the server only lists gear. What the press does is in find.test.tsx.
  const gear: SettingsApi["gear"] = async (id) => ({ ...(await sample.gear(id)), canRead: false, cannotRead: "Panoptes only lists gear for now" });
  return { api: { ...sample, createSwitch, gear, ...change }, createSwitch, login, sample };
}

test("what's there is in the order in which there's something to do, each with its reason", async () => {
  const { api } = await named();
  renderSettings("/settings/switches", { api });
  const one = await entry("192.0.2.0/24");
  await within(one).findByText("8 aren't read yet");
  expect(within(one).getAllByRole("heading", { level: 4 }).map((h) => h.textContent)).toEqual(["8 aren't read yet", "2 can't be read now", "1 known, and not read", "1 is read"]);
  const alone = within(one).getByRole("region", { name: "2 can't be read now" });
  expect(alone.textContent).toContain("ap-hallAccess point192.0.2.15Two devices have its address, and nobody knows which of them would get the login.");
  // What helps is about ticking and trying, and there's none of that here.
  expect(alone.textContent).not.toContain("Give one of them another address");
  expect(within(alone).queryByRole("button")).toBeNull();
  expect(within(one).getByRole("link", { name: "sw-office" }).getAttribute("href")).toBe("/device/dev_sw_office");
  // It isn't among the other finds too. The one that isn't there still is.
  const found = (await screen.findByRole("heading", { name: "Found on your networks" })).closest("section")!;
  expect(within(found).queryByRole("heading", { name: "sw-lab" })).toBeNull();
  expect(within(found).getByRole("heading", { name: "sw-yard" })).toBeTruthy();
});

test("adding one starts with what its network says, and it's in the list as read afterwards", async () => {
  const user = userEvent.setup();
  const { api, createSwitch, login } = await named();
  renderSettings("/settings/switches", { api });
  const one = await entry("192.0.2.0/24");
  await user.click(await within(one).findByRole("button", { name: "Add sw-lab" }));
  expect(((await within(one).findByLabelText("Login")) as HTMLSelectElement).value).toBe(login.id);
  expect((within(one).getByLabelText("Address") as HTMLInputElement).value).toBe("192.0.2.9");
  await user.click(within(one).getByRole("button", { name: "Add the gear" }));
  await waitFor(() => expect(createSwitch).toHaveBeenCalledWith(expect.objectContaining({ name: "sw-lab", address: "192.0.2.9", eyeId: "eye_eye-office" }), { version: "login", id: login.id }));
  await within(one).findByText("2 are read");
});

test("without anything there, it says why and what then", async () => {
  const { api } = await named({ gear: async () => list([]) });
  renderSettings("/settings/switches", { api });
  await within(await entry("192.0.2.0/24")).findByText(/Panoptes doesn't know of a switch, router or access point there yet/);
});

test("many that are read are folded away, and what the server says no to is shown", async () => {
  const user = userEvent.setup();
  const all = Array.from({ length: 7 }, (_, i): Gear => ({ key: "", addresses: [`192.0.2.${i + 1}`], name: `sw-${i}`, kind: "switch", maker: "", mac: "", deviceId: "", state: "read", why: "", help: "", marks: [], ticked: false, bothAnswer: false, handOverKey: "", handOverProblem: "" }));
  const { api } = await named({
    gear: async () => list(all, 3),
    updateManagementNetwork: async () => {
      throw new ConnectError("192.0.0.0/8 is too large", Code.InvalidArgument);
    },
  });
  renderSettings("/settings/switches", { api });
  const one = await entry("192.0.2.0/24");
  const folded = await within(one).findByText("7 are read");
  expect(folded.closest("details")!.open).toBe(false);
  expect(one.textContent).toContain("3 more don't fit in this list.");
  await user.click(within(one).getByRole("button", { name: "Edit 192.0.2.0/24" }));
  await user.click(await within(one).findByRole("button", { name: "Save the network" }));
  expect((await within(one).findByRole("alert")).textContent).toContain("too large");
});

test("whoever changes one from SNMPv3 to SNMPv2c is told once what that means", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/switches");
  const office = await entry("sw-office");
  await user.click(within(office).getByRole("button", { name: "Edit sw-office" }));
  await user.click(await within(office).findByLabelText("Enter a new login"));
  const warning = /With SNMPv2c, anybody on the way can read its community string/;
  if (within(office).queryByLabelText("What is it?")) await user.selectOptions(within(office).getByLabelText("What is it?"), "Something else");
  expect(within(office).queryByText(warning)).toBeNull();
  await user.click(within(office).getByRole("radio", { name: /SNMPv2c/ }));
  expect(within(office).getByRole("status").textContent).toMatch(warning);
  await user.click(within(office).getByRole("radio", { name: /SNMPv3/ }));
  expect(within(office).queryByText(warning)).toBeNull();
});

test("it can be used without a mouse, and axe has nothing to say", async () => {
  const user = userEvent.setup();
  const { api } = await named();
  renderSettings("/settings/switches", { api });
  const one = await entry("192.0.2.0/24");
  const add = await within(one).findByRole("button", { name: "Add sw-lab" });
  add.focus();
  await user.keyboard("{Enter}");
  expect((await within(one).findByLabelText("Login")) === document.activeElement).toBe(true);
  const { violations } = await axe.run(document.body, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } });
  expect(violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([]);
});

test("one from before its eyes asked there stays silent until somebody says otherwise", async () => {
  const user = userEvent.setup();
  const { api, sample } = await named();
  const [was] = await sample.managementNetworks();
  let asks = false;
  const startAsking = vi.fn(async () => ((asks = true), { ...was!, asks }));
  renderSettings("/settings/switches", { api: { ...api, startAsking, managementNetworks: async () => [{ ...was!, asks }] } });
  const one = await entry("192.0.2.0/24");
  expect(one.textContent).toContain("Nobody is asked there yet");
  await user.click(within(one).getByRole("button", { name: "Start asking 192.0.2.0/24" }));
  expect(startAsking).not.toHaveBeenCalled();
  const panel = within(one).getByRole("group", { name: "Start asking 192.0.2.0/24" });
  expect(panel.textContent).toContain("Once a day, its eye then sends every address in 192.0.2.0/24 one packet without a login");
  await user.click(within(panel).getByRole("button", { name: "Start asking" }));
  await waitFor(() => expect(startAsking).toHaveBeenCalledWith(was!.id));
  await waitFor(() => expect(one.textContent).not.toContain("Nobody is asked there yet"));
  expect(within(one).queryByRole("button", { name: "Start asking 192.0.2.0/24" })).toBeNull();
});

test("whoever was told that it's once a day reads one time that it isn't any more", async () => {
  const { api, sample } = await named();
  const [was] = await sample.managementNetworks();
  const show = (askedOnceADay: boolean, reads = true) => renderSettings("/settings/switches", { api: { ...api, readsGear: async () => reads, managementNetworks: async () => [{ ...was!, askedOnceADay }] } });
  const line = "New devices are asked at once now, not only once a day.";
  show(false);
  await screen.findByText(/are asked sooner/);
  expect((await entry("192.0.2.0/24")).textContent).not.toContain(line);
  cleanup();
  // It isn't true yet where the server only lists gear, and it doesn't count as seen.
  show(true, false);
  await within(await entry("192.0.2.0/24")).findByText("Panoptes only lists gear for now.");
  expect((await entry("192.0.2.0/24")).textContent).not.toContain(line);
  cleanup();
  show(true);
  await screen.findByText(line);
  cleanup();
  show(true);
  await screen.findByText(/are asked sooner/);
  expect((await entry("192.0.2.0/24")).textContent).not.toContain(line);
});

test.each([true, false])("that devices are asked sooner, and read by themselves, is only said where it's so: %s", async (reads) => {
  const user = userEvent.setup();
  const { api, sample } = await named();
  const [was] = await sample.managementNetworks();
  const says = (text: string | null) => (reads ? expect(text).toContain("are asked sooner: at most six more times a day by each eye.") : expect(text).not.toMatch(/sooner|at once|by itself/));
  const own = { ...api, readsGear: async () => reads };
  renderSettings("/settings/switches", { api: { ...own, managementNetworks: async () => [{ ...was!, asks: false }] } });
  const one = await entry("192.0.2.0/24");
  const intro = screen.getByText(/^Once a day, the eyes of a network send each address there one packet without a login/).parentElement!;
  await waitFor(() => says(intro.textContent));
  await user.click(within(one).getByRole("button", { name: "Start asking 192.0.2.0/24" }));
  says(within(one).getByRole("group", { name: "Start asking 192.0.2.0/24" }).textContent);
  cleanup();
  // And before the first network is saved.
  renderSettings("/settings/switches/find", { api: { ...own, managementNetworks: async () => [] } });
  await user.click(await screen.findByRole("radio", { name: "192.0.2.0/24 in main" }));
  await user.click(screen.getByRole("button", { name: "Choose this network" }));
  says((await screen.findByText(/once a day whether it takes SNMPv3/)).textContent);
  if (!reads) expect(screen.getByRole("main").textContent).not.toMatch(/may be read|gets? a login|has the login|how reading it goes/);
  cleanup();
  // Nor where nothing is read yet, or an eye is replaced.
  renderSettings("/settings/switches", { api: { ...own, switches: async () => [] } });
  const empty = await screen.findByText(/^Add the network that your switches are in/);
  await waitFor(() => expect(empty.textContent!.includes("then each device")).toBe(!reads));
  await user.click(await screen.findByRole("button", { name: "Edit 192.0.2.0/24" }));
  const by = await screen.findByLabelText("Read by");
  await waitFor(() => expect(by.closest(".field")!.textContent!.includes("everything goes on by itself")).toBe(reads));
});

test("whoever chooses SNMPv2c for a device behind a router or on IPv6 is told that nobody checks the MAC", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/switches/add");
  const address = await screen.findByLabelText("Address");
  const routedSentence = () => screen.queryByText("Nobody sees this device's MAC address, so the login goes to whoever has this address.");
  const ipv6Sentence = () => screen.queryByText("Nobody checks the MAC address for IPv6, so the login goes to whoever has this address.");
  if (screen.queryByLabelText("What is it?")) await user.selectOptions(screen.getByLabelText("What is it?"), "Something else");
  await user.selectOptions(screen.getByLabelText("Read by"), "eye_eye-office");
  await user.type(address, "192.0.2.9");
  await user.click(screen.getByRole("radio", { name: /SNMPv2c/ }));
  expect(routedSentence()).toBeNull(); // the eye is on that network
  expect(ipv6Sentence()).toBeNull();
  await user.clear(address);
  await user.type(address, "10.40.0");
  expect(routedSentence()).toBeNull(); // that isn't an address yet
  await user.type(address, ".9");
  expect(routedSentence()).not.toBeNull();
  await user.click(screen.getByRole("radio", { name: /SNMPv3/ }));
  expect(routedSentence()).toBeNull();
  await user.click(screen.getByRole("radio", { name: /SNMPv2c/ }));
  await user.clear(address);
  await user.type(address, "2001:db8::9");
  expect(routedSentence()).toBeNull();
  expect(ipv6Sentence()).not.toBeNull();
  await user.selectOptions(screen.getByLabelText("Read by"), "Nobody, for now");
  expect(routedSentence()).toBeNull(); // nothing is sent then
  expect(ipv6Sentence()).toBeNull();
});

test("an eye is replaced in one save, and a second one takes a word more", async () => {
  const user = userEvent.setup();
  const updateManagementNetwork = vi.fn(async () => (await sample.managementNetworks())[0]!);
  const { api, sample } = await named({ updateManagementNetwork });
  renderSettings("/settings/switches", { api });
  const one = await entry("192.0.2.0/24");
  await user.click(within(one).getByRole("button", { name: "Edit 192.0.2.0/24" }));
  const by = await within(one).findByLabelText<HTMLSelectElement>("Read by");
  expect(by.value).toBe("eye_eye-office");
  await user.selectOptions(by, "eye_eye-warehouse");
  await user.click(within(one).getByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ eyeIds: ["eye_eye-warehouse"] })));

  await user.click(await within(one).findByRole("button", { name: "Edit 192.0.2.0/24" }));
  await user.click(await within(one).findByRole("button", { name: "Let a second one read there too" }));
  await user.click(within(one).getByRole("checkbox", { name: /^eye-warehouse at/ }));
  await user.click(within(one).getByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ eyeIds: ["eye_eye-office", "eye_eye-warehouse"] })));
});

test("a network whose eye was revoked asks for another one", async () => {
  const user = userEvent.setup();
  const { api, sample } = await named();
  const [was] = await sample.managementNetworks();
  renderSettings("/settings/switches", { api: { ...api, managementNetworks: async () => [{ ...was!, settings: { ...was!.settings, eyeIds: ["gone"] } }] } });
  const one = await entry("192.0.2.0/24");
  await user.click(within(one).getByRole("button", { name: "Edit 192.0.2.0/24" }));
  const by = await within(one).findByLabelText<HTMLSelectElement>("Read by");
  expect([by.value, by.required]).toEqual(["", true]);
});

test("one that isn't at its address has no eye to choose, unless somebody knows where it is", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const switches = async () => (await sample.switches()).map((s) => (s.id === "switch_office" ? { ...s, poller: undefined, displaced: new Date(), state: "off" as const, message: "other hardware answers at its address", settings: { ...s.settings, eyeId: "" } } : s));
  renderSettings("/settings/switches", { api: { ...sample, switches } });
  const office = await entry("sw-office");
  expect(office.textContent).toContain("Nobody reads it: other hardware answers at its address");
  await user.click(within(office).getByRole("button", { name: "Edit sw-office" }));
  await within(office).findByText(/^It isn't at this address any more/);
  expect(within(office).queryByLabelText("Read by")).toBeNull();
  await user.type(within(office).getByLabelText("Address"), "8");
  expect(within(office).getByLabelText("Read by")).toBeTruthy();
});

test("one that something else has replaced, and that still has its eye, keeps the choice", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const switches = async () => (await sample.switches()).map((s) => (s.id === "switch_office" ? { ...s, displaced: new Date(), state: "error" as const, message: "other hardware answers at its address" } : s));
  renderSettings("/settings/switches", { api: { ...sample, switches } });
  const office = await entry("sw-office");
  await user.click(within(office).getByRole("button", { name: "Edit sw-office" }));
  expect((await within(office).findByLabelText<HTMLSelectElement>("Read by")).value).toBe("eye_eye-office");
});

test("a community string is only sent by itself if somebody ticks that, and the page says who can read it", async () => {
  const user = userEvent.setup();
  const { sample } = await named();
  const old = await sample.createLogin("Old switches", { version: "v2c", community: "a secret", byVrf: {} });
  const updateManagementNetwork = vi.fn(sample.updateManagementNetwork);
  renderSettings("/settings/switches", { api: { ...sample, updateManagementNetwork } });
  const one = await entry("192.0.2.0/24");
  await user.click(within(one).getByRole("button", { name: "Edit 192.0.2.0/24" }));
  // It's no question for a login that's encrypted.
  await within(one).findByRole("checkbox", { name: /^Old switches/ });
  expect(within(one).queryByRole("checkbox", { name: /by itself/ })).toBeNull();
  await user.click(within(one).getByRole("checkbox", { name: /^Old switches/ }));
  const tick = within(one).getByRole<HTMLInputElement>("checkbox", { name: "Send this community string by itself to network gear that's found here" });
  expect(tick.checked).toBe(false);
  expect(one.textContent).toContain("Anybody who can listen in this network can read it.");
  expect(one.textContent).toContain("Turning this off stops nothing that's read already.");
  expect(one.textContent).not.toContain("The other community strings");
  await user.click(tick);
  await user.click(within(one).getByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ sendsV2c: true })));
  await within(one).findByText(/Its community string goes by itself to network gear/);
  // Without such a login, there's nothing to send.
  await user.click(await within(one).findByRole("button", { name: "Edit 192.0.2.0/24" }));
  await user.click(await within(one).findByRole("checkbox", { name: /^Old switches/ }));
  await user.click(within(one).getByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ sendsV2c: false })));
  expect(old.id).not.toBe("");
});
