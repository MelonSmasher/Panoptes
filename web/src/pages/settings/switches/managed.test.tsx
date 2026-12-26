import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { SettingsApi, SnmpCredentials } from "../data/types";
import { renderSettings } from "../testing";

const entry = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;
const v3: SnmpCredentials = { version: "v3", user: "panoptes", auth: "sha256", authPassphrase: "first secret", priv: "aes128", privPassphrase: "second secret" };

async function named(change: Partial<SettingsApi> = {}) {
  const sample = createSampleSettings();
  const login = await sample.createLogin("Office switches", v3);
  await sample.addNetworks({ login: { id: login.id }, networks: [{ cidr: "192.0.2.0/24", spaceId: "aspace_main" }] });
  return { api: { ...sample, ...change }, sample };
}

test("an error when saving leaves the network open for editing", async () => {
  const user = userEvent.setup();
  const { api } = await named({
    updateManagementNetwork: async () => {
      throw new ConnectError("192.0.0.0/8 is too large", Code.InvalidArgument);
    },
  });
  renderSettings("/settings/switches", { api });
  const one = await entry("192.0.2.0/24");
  await user.click(within(one).getByRole("button", { name: "Edit 192.0.2.0/24" }));
  const network = await within(one).findByLabelText("Network");
  await user.clear(network);
  await user.type(network, "192.0.0.0/8");
  await user.click(within(one).getByRole("button", { name: "Save the network" }));
  expect((await within(one).findByRole("alert")).textContent).toContain("too large");
  expect((network as HTMLInputElement).value).toBe("192.0.0.0/8");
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
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ eyeIds: ["eye_eye-warehouse"] }), expect.any(String)));

  await user.click(await within(one).findByRole("button", { name: "Edit 192.0.2.0/24" }));
  await user.click(await within(one).findByRole("button", { name: "Add a second eye" }));
  await user.click(within(one).getByRole("checkbox", { name: /^eye-warehouse at/ }));
  await user.click(within(one).getByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ eyeIds: ["eye_eye-office", "eye_eye-warehouse"] }), expect.any(String)));
});

test.each([true, false])("a network whose eye was revoked asks for a replacement, even with just one left (%s)", async (onlyOne) => {
  const user = userEvent.setup();
  const { api, sample } = await named();
  const [was] = await sample.managementNetworks();
  const eyes = async () => (await sample.eyes()).filter((eye) => !onlyOne || eye.id === "eye_eye-warehouse");
  const updateManagementNetwork = vi.fn(sample.updateManagementNetwork);
  const managementNetworks = async () => [{ ...was!, settings: { ...was!.settings, eyeIds: ["gone"] } }];
  renderSettings("/settings/switches", { api: { ...api, eyes, managementNetworks, updateManagementNetwork } });
  const one = await entry("192.0.2.0/24");
  await user.click(within(one).getByRole("button", { name: "Edit 192.0.2.0/24" }));
  const by = await within(one).findByLabelText<HTMLSelectElement>("Read by");
  expect([by.value, by.required]).toEqual([onlyOne ? "eye_eye-warehouse" : "", true]);
  if (onlyOne) expect(within(one).queryByRole("button", { name: "Add a second eye" })).toBeNull();
  await user.selectOptions(by, "eye_eye-warehouse");
  await user.click(within(one).getByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenCalledWith(was!.id, expect.objectContaining({ eyeIds: ["eye_eye-warehouse"] }), expect.any(String)));
});

test.each(["its eye", "every eye"])("an open network form keeps the draft and the selected eye when %s is revoked", async (which) => {
  const user = userEvent.setup();
  const { api, sample } = await named();
  let revoked = false;
  const eyes = vi.fn(async () => (await sample.eyes()).map((e) => (revoked && (which === "every eye" || e.id === "eye_eye-office") ? { ...e, state: "revoked" as const, revoked: new Date() } : e)));
  const updateManagementNetwork = vi.fn((..._given: Parameters<typeof sample.updateManagementNetwork>) => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted)));
  renderSettings("/settings/switches", { api: { ...api, eyes, updateManagementNetwork } });
  const one = await entry("192.0.2.0/24");
  await user.click(within(one).getByRole("button", { name: "Edit 192.0.2.0/24" }));
  const network = await within(one).findByLabelText<HTMLInputElement>("Network");
  await user.clear(network);
  await user.type(network, "192.0.2.0/25");
  revoked = true;
  const before = eyes.mock.calls.length;
  // It's refused, and the page reads everything again.
  await user.click(within(one).getByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(eyes.mock.calls.length).toBeGreaterThan(before));
  await user.click(await within(one).findByRole("button", { name: "Save mine anyway" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenCalledTimes(2));
  expect([network.isConnected, network.value]).toEqual([true, "192.0.2.0/25"]);
  expect(within(one).getByLabelText<HTMLSelectElement>("Read by").value).toBe("eye_eye-office");
  expect(updateManagementNetwork.mock.calls[1]![1].eyeIds).toEqual(["eye_eye-office"]);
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

test("when somebody else changes a network first, it shows what's different and saves anyway", async () => {
  const user = userEvent.setup();
  const { api, sample } = await named();
  const old = await sample.createLogin("Old switches", { version: "v2c", community: "a secret", byVrf: {} });
  const [was] = await sample.managementNetworks();
  let rev = "r1";
  const managementNetworks = async () => (await sample.managementNetworks()).map((m) => (m.id === was!.id ? { ...m, revision: rev } : m));
  const updateManagementNetwork = vi.fn(async (...[id, settings, seen]: Parameters<typeof sample.updateManagementNetwork>) => {
    if (seen !== rev) throw new ConnectError("somebody has changed this since you opened it", Code.Aborted);
    rev = "r3";
    return sample.updateManagementNetwork(id, settings);
  });
  renderSettings("/settings/switches", { api: { ...api, managementNetworks, updateManagementNetwork } });
  const one = await entry("192.0.2.0/24");
  await user.click(within(one).getByRole("button", { name: "Edit 192.0.2.0/24" }));
  const cidr = await within(one).findByLabelText<HTMLInputElement>("Network");
  await user.clear(cidr);
  await user.type(cidr, "192.0.2.0/25");
  await sample.updateManagementNetwork(was!.id, { ...was!.settings, cidr: "192.0.2.128/25", loginIds: [...was!.settings.loginIds, old.id], sendsV2c: true });
  rev = "r2";
  await user.click(within(one).getByRole("button", { name: "Save the network" }));
  const notice = (await within(one).findByRole("alert")).textContent;
  expect(notice).toContain("Network192.0.2.128/25");
  expect(notice).toContain("Community string sent by itselfOld switches");
  expect(cidr.value).toBe("192.0.2.0/25");
  await user.click(within(one).getByRole("button", { name: "Save mine anyway" }));
  await screen.findByText("Saved 192.0.2.0/25.");
  expect(updateManagementNetwork.mock.calls.at(-1)![2]).toBe("r2");
});

test("adding a device with the keyboard starts with the network's login, eye and address", async () => {
  const user = userEvent.setup();
  const { sample } = await named();
  const [network] = await sample.managementNetworks();
  const createSwitch = vi.fn(sample.createSwitch);
  const gear: SettingsApi["gear"] = async () => ({
    all: [{ key: "", addresses: ["192.0.2.9"], name: "sw-lab", kind: "switch", maker: "", mac: "", deviceId: "", state: "waits", why: "", help: "", marks: ["lldp"], ticked: false, bothAnswer: false, handOverKey: "", handOverProblem: "" }],
    more: 0, canRead: false, cannotRead: "", revision: "1", goesOn: { logins: [], eyes: [] }, paused: [], shortLogins: [], seesLittle: "",
  });
  renderSettings("/settings/switches", { api: { ...sample, gear, createSwitch, readsGear: async () => false } });
  const one = await entry("192.0.2.0/24");
  const add = await within(one).findByRole("button", { name: "Add sw-lab" });
  add.focus();
  await user.keyboard("{Enter}");
  const login = await within(one).findByLabelText<HTMLSelectElement>("Login");
  expect(document.activeElement).toBe(login);
  expect(login.value).toBe(network!.logins[0]!.id);
  expect((within(one).getByLabelText("Address") as HTMLInputElement).value).toBe("192.0.2.9");
  within(one).getByRole("button", { name: "Add the gear" }).focus();
  await user.keyboard("{Enter}");
  await waitFor(() => expect(createSwitch).toHaveBeenCalledWith(expect.objectContaining({ name: "sw-lab", address: "192.0.2.9", eyeId: "eye_eye-office" }), { version: "login", id: login.value }));
});

test("editing a mixed network keeps automatic SNMPv2c off", async () => {
  const user = userEvent.setup();
  const { sample } = await named();
  const [was] = await sample.managementNetworks();
  const old = await sample.createLogin("Old", { version: "v2c", community: "for reading", byVrf: {} });
  await sample.updateManagementNetwork(was!.id, { ...was!.settings, loginIds: [...was!.settings.loginIds, old.id], sendsV2c: false });
  const updateManagementNetwork = vi.fn(sample.updateManagementNetwork);
  renderSettings("/settings/switches", { api: { ...sample, updateManagementNetwork } });
  const network = await entry("192.0.2.0/24");
  await user.click(within(network).getByRole("button", { name: "Edit 192.0.2.0/24" }));
  await user.click(await within(network).findByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenCalledWith(was!.id, expect.objectContaining({ sendsV2c: false }), expect.any(String)));
});

test("an address approved for the first time under SNMPv3 can be removed again", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const mac = "00:00:5e:00:53:01";
  await sample.approveSwitchMac("switch_office", mac);
  const removeSwitchMac = vi.fn(sample.removeSwitchMac);
  renderSettings("/settings/switches", { api: { ...sample, removeSwitchMac } });
  const office = await entry("sw-office");
  const remove = await within(office).findByRole("button", { name: `Remove approved MAC ${mac} from sw-office` });
  remove.focus();
  await user.keyboard("{Enter}");
  await screen.findByText(`Removed ${mac} from sw-office.`);
  expect(removeSwitchMac).toHaveBeenCalledWith("switch_office", mac);
  expect(office.textContent).not.toContain("Approved MAC address");
});

test("saving another field keeps the community string choice while the question is hidden", async () => {
  const user = userEvent.setup();
  const { sample } = await named();
  const login = await sample.createLogin("Older gear", { version: "v2c", community: "a secret", byVrf: {} });
  const [one] = await sample.managementNetworks();
  await sample.updateManagementNetwork(one!.id, { ...one!.settings, loginIds: [login.id], sendsV2c: true });
  const updateManagementNetwork = vi.fn(sample.updateManagementNetwork);
  renderSettings("/settings/switches", { api: { ...sample, readsGear: async () => false, updateManagementNetwork } });
  await user.click(await screen.findByRole("button", { name: "Edit 192.0.2.0/24" }));
  await user.selectOptions(await screen.findByLabelText("Read by"), "eye_eye-warehouse");
  expect(screen.queryByRole("checkbox", { name: /by itself/ })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Save the network" }));
  await waitFor(() => expect(updateManagementNetwork).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ sendsV2c: true }), expect.any(String)));
});
