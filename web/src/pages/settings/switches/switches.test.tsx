import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { describe, expect, test, vi } from "vitest";
import guide from "../../../../../docs/first-switch.md?raw";
import { createSampleApi } from "../../search/data/sample";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";
import { guess, kinds } from "./kinds";

const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

const pick = async (user: ReturnType<typeof userEvent.setup>, kind = "Something else") => user.selectOptions(await screen.findByLabelText("What is it?"), kind);

async function credentials(user: ReturnType<typeof userEvent.setup>) {
  if (!screen.queryByLabelText("User")) await pick(user);
  await user.type(await screen.findByLabelText("User"), "reader");
  await user.type(screen.getByLabelText("Passphrase for authentication"), "first secret");
  await user.type(screen.getByLabelText("Passphrase for encryption"), "second secret");
}

function setUp() {
  const sample = createSampleSettings();
  const createSwitch = vi.fn(sample.createSwitch);
  const updateSwitch = vi.fn(sample.updateSwitch);
  return { api: { ...sample, createSwitch, updateSwitch }, createSwitch, updateSwitch };
}

describe("the list", () => {
  test("says how reading each one goes", async () => {
    renderSettings("/settings/switches");
    const office = await row("sw-office");
    expect(office.textContent).toContain("Read without trouble");
    expect(office.textContent).toContain("192.0.2.8, at Office, read by eye-office");
    expect(within(office).getByRole("link", { name: "sw-office" }).getAttribute("href")).toBe("/device/dev_sw_office");
    const warehouse = await row("sw-warehouse");
    expect(warehouse.textContent).toContain("Can't be read: it hasn't answered for 2 hours");
    // What that means is said once for all of them.
    expect(warehouse.textContent).toContain("SNMPv2c, not encrypted");
    expect(screen.getAllByText(/^SNMPv2c isn't encrypted, so whoever can listen in/)).toHaveLength(1);
  });

  test("descriptions in suggestions and test results keep line breaks and expose direction overrides", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings();
    const description = "Northgate\r\nNX-24\nVersion 7.4\u202e";
    const { open, dismissed } = await sample.suggestions();
    renderSettings("/settings/switches", {
      api: {
        suggestions: async () => ({ open: open.map((one) => ({ ...one, description })), dismissed }),
        testSwitch: async (id) => ({ ...(await sample.testSwitch(id)), description }),
      },
    });
    const shown = "Northgate\nNX-24\nVersion 7.4\\u202e";
    expect((await row("sw-lab")).textContent).toContain(shown);
    await user.click(await screen.findByRole("button", { name: "Test sw-office" }));
    expect((await screen.findByText("It can be read.")).closest("p")!.textContent).toContain(shown);
  });

  test("where LLDP is off, it says that EDP is too", async () => {
    const [office] = await createSampleSettings().switches();
    const collectors = office!.collectors.map((c) => (c.method === "snmp_lldp" || c.method === "snmp_cdp" ? { ...c, state: "disabled" as const } : c));
    renderSettings("/settings/switches", { api: { switches: async () => [{ ...office!, collectors }] } });
    const entry = await row("sw-office");
    const reading = (what: string) => within(entry).getByText(what).closest("tr")!.textContent;
    expect(reading("Neighbors that speak LLDP")).toContain("LLDP and EDP are off");
    expect(reading("Neighbors that speak CDP")).toMatch(/Off$/);
  });

  test("nobody asks for the ports of one that hasn't been read yet", async () => {
    const switchPorts = vi.fn(createSampleApi().switchPorts);
    const [office, warehouse] = await createSampleSettings().switches();
    renderSettings("/settings/switches", { api: { switches: async () => [{ ...office!, deviceId: "" }, warehouse!] }, search: { switchPorts } });
    await row("sw-office");
    await waitFor(() => expect(switchPorts).toHaveBeenCalled());
    expect(new Set(switchPorts.mock.calls.map(([id]) => id))).toEqual(new Set(["dev_sw_warehouse"]));
  });

  test("one that nobody reads can't be tested", async () => {
    const [office] = await createSampleSettings().switches();
    renderSettings("/settings/switches", { api: { switches: async () => [{ ...office!, poller: undefined, access: undefined, state: "off" }] } });
    const entry = await row("sw-office");
    expect(entry.textContent).toContain("Nobody reads it");
    expect(entry.textContent).toContain("It has no login");
    expect(within(entry).queryByRole("button", { name: /^Test/ })).toBeNull();
  });
});

describe("adding one", () => {
  test("with SNMPv3, whose passphrases are nowhere on the page afterwards", async () => {
    const user = userEvent.setup();
    const { api, createSwitch } = setUp();
    renderSettings("/settings/switches/add", { api });
    await pick(user);
    await user.type(await screen.findByLabelText("Name"), "sw-new");
    await user.type(screen.getByLabelText("Address"), "192.0.2.12");
    await user.type(screen.getByLabelText("User"), "reader");
    await user.type(screen.getByLabelText("Passphrase for authentication"), "first secret");
    await user.type(screen.getByLabelText("Passphrase for encryption"), "second secret");
    await user.click(screen.getByRole("button", { name: "Add the gear" }));
    await screen.findByText(/^Added sw-new\. Test it/);
    const [settings, access] = createSwitch.mock.calls[0]!;
    expect(settings).toMatchObject({ name: "sw-new", address: "192.0.2.12", port: 161, profile: "auto", vrfs: [], ports: [], fdbMinutes: 0 });
    expect(settings.eyeId).not.toBe("");
    expect(access).toEqual({ version: "v3", user: "reader", auth: "sha256", authPassphrase: "first secret", priv: "aes128", privPassphrase: "second secret" });
    expect(document.body.innerHTML).not.toContain("secret\"");
  });

  test("a UniFi switch has one password, and the protocols that it knows", async () => {
    const user = userEvent.setup();
    const { api, createSwitch } = setUp();
    renderSettings("/settings/switches/add", { api });
    const what = await screen.findByLabelText<HTMLSelectElement>("What is it?");
    expect([what.value, what.checkValidity(), document.activeElement]).toEqual(["", false, what]);
    expect(screen.queryByLabelText("User")).toBeNull(); // what to ask for depends on it
    await pick(user, "UniFi");
    expect(screen.getByText(/CyberSecure, Traffic Logging/)).toBeTruthy();
    expect(screen.queryByLabelText("Authentication")).toBeNull();
    expect(screen.queryByLabelText(/^Passphrase/)).toBeNull();
    await user.type(screen.getByLabelText("Name"), "sw-new");
    await user.type(screen.getByLabelText("Address"), "192.0.2.12");
    await user.type(screen.getByLabelText("User"), "reader");
    await user.type(screen.getByLabelText("Password"), "only secret");
    await user.click(screen.getByRole("button", { name: "Add the gear" }));
    await waitFor(() => expect(createSwitch).toHaveBeenCalled());
    expect(createSwitch.mock.calls[0]![1]).toEqual({ version: "v3", user: "reader", auth: "sha1", authPassphrase: "only secret", priv: "aes128", privPassphrase: "only secret" });
  });

  test("the others start with what they're sure to know, and with the guide's commands", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/switches/add");
    const protocols = () => ["Authentication", "Encryption"].map((label) => screen.getByLabelText<HTMLSelectElement>(label).value);
    await pick(user, "Something else");
    expect(protocols()).toEqual(["sha256", "aes128"]);
    expect(screen.queryByRole("group", { name: "What to enter on the switch" })).toBeNull();
    for (const kind of ["cisco", "extreme"] as const) {
      await pick(user, kinds[kind].name);
      expect(protocols()).toEqual(["sha1", "aes128"]);
      expect(screen.getByRole("group", { name: "What to enter on the switch" }).querySelector("code")!.textContent).toBe(kinds[kind].commands);
      expect(guide).toContain(`\`\`\`\n${kinds[kind].commands}\n\`\`\``);
    }
    // They can know more than that.
    await user.selectOptions(screen.getByLabelText("Authentication"), "SHA-512");
    expect(protocols()).toEqual(["sha512", "aes128"]);
  });

  test("a suggestion says what it is, if that's clear", async () => {
    const [suggestion] = (await createSampleSettings().suggestions()).open;
    const says = (description: string) => guess({ ...suggestion!, description });
    expect(["Cisco IOS Software, Version 15.2", "ExtremeXOS (Example) version 31", "Ubiquiti UniFi Example 24", "Northgate NX-24, not from San Francisco", "extremely fast", ""].map(says)).toEqual(["cisco", "extreme", "unifi", undefined, undefined, undefined]);
  });

  test("with a community string, VRFs and ports", async () => {
    const user = userEvent.setup();
    const { api, createSwitch } = setUp();
    renderSettings("/settings/switches/add", { api });
    await pick(user);
    await user.type(await screen.findByLabelText("Name"), "core");
    await user.type(screen.getByLabelText("Address"), "192.0.2.13");
    await user.click(screen.getByLabelText("SNMPv2c"));
    await user.type(screen.getByLabelText("Community string"), "readonly");
    await user.click(screen.getByText("Site, intervals, VRFs and ports"));
    await user.click(screen.getByRole("button", { name: "Add a VRF" }));
    const vrf = within(screen.getByRole("group", { name: "VRFs, 1" }));
    await user.type(vrf.getByLabelText("Name on the router"), "guest");
    await user.selectOptions(vrf.getByLabelText("Address space"), "guest");
    await user.type(vrf.getByLabelText("Community string of its own"), "other");
    await user.click(screen.getByRole("button", { name: "Add a port" }));
    const port = within(screen.getByRole("group", { name: "Ports that Panoptes gets wrong, 1" }));
    await user.type(port.getByLabelText("Name on the switch"), "Gi1/0/1");
    await user.selectOptions(port.getByLabelText("What the port is for"), "It leads to another switch");
    await user.click(screen.getByRole("button", { name: "Add the gear" }));
    await waitFor(() => expect(createSwitch).toHaveBeenCalled());
    const [settings, access] = createSwitch.mock.calls[0]!;
    expect(settings.vrfs).toEqual([{ name: "guest", spaceId: "aspace_guest", context: "" }]);
    expect(settings.ports).toEqual([{ name: "Gi1/0/1", treatAs: "uplink" }]);
    expect(access).toEqual({ version: "v2c", community: "readonly", byVrf: { guest: "other" } });
  });
});

describe("editing one", () => {
  test("one of its ports is in the form already if a link was about that, and only counts once it's saved", async () => {
    const user = userEvent.setup();
    const { api, updateSwitch } = setUp();
    renderSettings("/settings/switches/edit/dev_sw_office?port=Gi1%2F0%2F2", { api });
    const port = within(await screen.findByRole("group", { name: "Ports that Panoptes gets wrong, 2" }));
    expect(port.getByLabelText<HTMLInputElement>("Name on the switch").value).toBe("Gi1/0/2");
    expect(document.activeElement).toBe(port.getByLabelText("What the port is for"));
    expect(screen.getByText("Site, intervals, VRFs and ports").closest("details")!.open).toBe(true);
    expect(updateSwitch).not.toHaveBeenCalled();
    await user.selectOptions(port.getByLabelText("What the port is for"), "Devices are plugged in there");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Saved sw-office.");
    expect(updateSwitch.mock.calls[0]![1].ports).toEqual([{ name: "Gi1/0/9", treatAs: "edge" }, { name: "Gi1/0/2", treatAs: "edge" }]);
  });

  test("a port that somebody has set before is there once", async () => {
    const { api } = setUp();
    renderSettings("/settings/switches/edit/dev_sw_office?port=Gi1%2F0%2F9", { api });
    await screen.findByRole("group", { name: "Ports that Panoptes gets wrong, 1" });
    expect(screen.queryByRole("group", { name: "Ports that Panoptes gets wrong, 2" })).toBeNull();
  });

  test("what could restart it is only asked if somebody says so, and only such a switch has that", async () => {
    const user = userEvent.setup();
    const { api, updateSwitch } = setUp();
    const [office, warehouse] = await api.switches();
    const why = "not asked, because version 16.9.3 of Cisco's software can restart the device when somebody reads its LLDP neighbors";
    const cisco = { ...office!, collectors: office!.collectors.map((c) => (c.method === "snmp_lldp" ? { ...c, message: why } : c)) };
    const extreme = { ...warehouse!, collectors: [...warehouse!.collectors, { ...warehouse!.collectors[0]!, method: "snmp_edp" }], settings: { ...warehouse!.settings, carefulNeighbors: "never" as const } };
    const plain = { ...office!, id: "plain", settings: { ...office!.settings, name: "sw-plain" } };
    renderSettings("/settings/switches", { api: { ...api, switches: async () => [cisco, extreme, plain] } });
    await user.click(await screen.findByRole("button", { name: "Edit sw-plain" }));
    expect(screen.queryByLabelText(/^Ask for its neighbors over/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(await screen.findByRole("button", { name: "Edit sw-warehouse" }));
    expect((await screen.findByLabelText<HTMLSelectElement>("Ask for its neighbors over EDP")).value).toBe("never");
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
    const choice = await screen.findByLabelText<HTMLSelectElement>("Ask for its neighbors over LLDP");
    expect(choice.value).toBe("");
    await user.selectOptions(choice, "Anyway, even if it can restart the switch");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(updateSwitch).toHaveBeenCalled());
    expect(updateSwitch.mock.calls[0]![1]).toMatchObject({ name: "sw-office", carefulNeighbors: "anyway" });
  });

  test("only a Nexus asks whether the devices of each VLAN are read, and nobody has to press anything", async () => {
    const user = userEvent.setup();
    const { api } = setUp();
    const [office] = await api.switches();
    const says = (id: string, name: string, message: string, carefulNeighbors: "" | "anyway" = "") => ({
      ...office!, id, settings: { ...office!.settings, name, carefulNeighbors }, collectors: office!.collectors.map((c) => (c.method === "snmp_fdb" ? { ...c, message } : c)),
    });
    const how = "read VLAN by VLAN, which nobody has tried on a real Nexus yet";
    const old = "not asked, because version 7.0(3)I7(8) of NX-OS has bugs";
    const refuses = "the switch keeps the devices of each VLAN apart, and refused the context vlan-30. Whoever looks after it can allow that, for each VLAN";
    const ios = "VLAN 30: the device doesn't answer for this context";
    renderSettings("/settings/switches", { api: { ...api, switches: async () => [says("nexus", "sw-nexus", how), says("old", "sw-old", old), says("refuses", "sw-refuses", refuses, "anyway"), says("ios", "sw-ios", ios, "anyway"), says("plain", "sw-plain", "")] } });
    for (const [name, value] of [["sw-nexus", ""], ["sw-old", ""], ["sw-refuses", "anyway"]]) {
      await user.click(await screen.findByRole("button", { name: `Edit ${name}` }));
      expect((await screen.findByLabelText<HTMLSelectElement>("Read the devices of each VLAN")).value).toBe(value);
      expect(screen.queryByLabelText("Ask for its neighbors over LLDP")).toBeNull();
      await user.click(screen.getByRole("button", { name: "Cancel" }));
    }
    await user.click(await screen.findByRole("button", { name: "Edit sw-ios" }));
    expect((await screen.findByLabelText<HTMLSelectElement>("Ask for its neighbors over LLDP")).value).toBe("anyway");
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(await screen.findByRole("button", { name: "Edit sw-plain" }));
    expect(screen.queryByLabelText("Read the devices of each VLAN")).toBeNull();
    expect(screen.queryByRole("button", { name: /VLAN/ })).toBeNull();
  });

  test("keeps the credentials", async () => {
    const user = userEvent.setup();
    const { api, updateSwitch } = setUp();
    renderSettings("/settings/switches", { api });
    await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
    expect(screen.queryByLabelText("User")).toBeNull();
    await user.type(await screen.findByLabelText("Name"), "-2");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Saved sw-office-2.");
    const [, settings, access] = updateSwitch.mock.calls[0]!;
    expect(settings.ports).toEqual([{ name: "Gi1/0/9", treatAs: "edge" }]);
    expect(access).toBeUndefined();
  });

  test("another address needs them again", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/switches");
    await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
    await user.type(await screen.findByLabelText("Address"), "0");
    expect(screen.getByLabelText<HTMLInputElement>("Enter a new login").disabled).toBe(true);
    expect(screen.getByText(/because the address, its address space or the port changed/)).toBeTruthy();
    expect(screen.getByLabelText<HTMLInputElement>("Passphrase for authentication").required).toBe(true);
  });

  // The same address in another address space is another device.
  test("another address space needs them again, and the same one doesn't", async () => {
    const user = userEvent.setup();
    const { api, updateSwitch } = setUp();
    renderSettings("/settings/switches", { api });
    await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
    const fresh = await screen.findByLabelText<HTMLInputElement>("Enter a new login");
    await user.click(screen.getByText("Site, intervals, VRFs and ports"));
    const space = screen.getByLabelText<HTMLSelectElement>("Address space");
    const was = space.value;
    const other = [...space.options].find((o) => o.value !== was && o.value !== "")!.value;
    await user.selectOptions(space, other);
    expect(fresh.checked).toBe(true);
    expect(fresh.disabled).toBe(true);
    expect(screen.getByText(/because the address, its address space or the port changed/)).toBeTruthy();
    await user.selectOptions(space, was);
    expect(fresh.checked).toBe(false);
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/^Saved sw-office/);
    expect(updateSwitch.mock.calls[0]![2]).toBeUndefined();
  });

  // A switch that has no address space of its own yet is in the one of its site, or of its eye's.
  test("a site or an eye in another address space needs them again too", async () => {
    const user = userEvent.setup();
    const { api } = setUp();
    const { sites } = await api.network();
    const [here, elsewhere] = [sites.find((s) => s.name === "Office")!, sites.find((s) => s.space.id !== sites.find((o) => o.name === "Office")!.space.id)!];
    const switches = async () =>
      (await createSampleSettings().switches()).map((s) => (s.settings.name === "sw-office" ? { ...s, settings: { ...s.settings, siteId: "", spaceId: "" }, space: here.space } : s));
    renderSettings("/settings/switches", { api: { ...api, switches } });
    await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
    const fresh = await screen.findByLabelText<HTMLInputElement>("Enter a new login");
    expect(fresh.checked).toBe(false);
    await user.click(screen.getByText("Site, intervals, VRFs and ports"));
    await user.selectOptions(screen.getByLabelText("What's plugged in is at"), elsewhere.id);
    expect(fresh.checked).toBe(true);
    await user.selectOptions(screen.getByLabelText("What's plugged in is at"), "");
    expect(fresh.checked).toBe(false);
    await user.selectOptions(screen.getByLabelText("Read by"), "eye_eye-lab");
    expect(fresh.checked).toBe(true);
  });
});

describe("logins", () => {
  const office = { version: "v3" as const, user: "panoptes", auth: "sha256", authPassphrase: "", priv: "aes128", privPassphrase: "" };
  /** The sample, with two more switches that are read like sw-office. */
  async function alike() {
    const { api, createSwitch, updateSwitch } = setUp();
    const [first] = await api.switches();
    for (const [name, address] of [["ap-loft", "192.0.2.31"], ["sw-cellar", "10.9.9.9"]] as const) await api.createSwitch({ ...first!.settings, name, address, ports: [] }, office);
    createSwitch.mockClear();
    return { api, createSwitch, updateSwitch };
  }

  test("nobody is asked to share one that only one has", async () => {
    renderSettings("/settings/switches");
    await row("sw-office");
    await screen.findByRole("heading", { name: "Logins" });
    expect(screen.queryByText(/the same login/)).toBeNull();
  });

  test("switches with the same one are offered to share it, and it says which and where", async () => {
    const user = userEvent.setup();
    const { api } = await alike();
    const shareLogin = vi.fn(api.shareLogin);
    renderSettings("/settings/switches", { api: { ...api, shareLogin } });
    const offer = within(await screen.findByRole("region", { name: "3 devices with the same login" }));
    expect(screen.getByRole("region", { name: "3 devices with the same login" }).textContent).toContain("As one login, a new passphrase is entered once, not 3 times.SNMPv3 as panoptes, encrypted: ap-loft, sw-cellar, and sw-office");
    expect(shareLogin).not.toHaveBeenCalled();
    await user.click(offer.getByRole("button", { name: "Make it one login" }));
    const rows = within(offer.getByRole("table", { name: "These devices" })).getAllByRole("row").slice(1).map((r) => [...r.children].map((c) => c.textContent));
    expect(rows).toEqual([
      ["ap-loft", "192.0.2.31", "192.0.2.0/24", "eye-office"],
      ["sw-cellar", "10.9.9.9", "In none of the ranges", "eye-office"],
      ["sw-office", "192.0.2.8", "192.0.2.0/24", "eye-office"],
    ]);
    // It's called like the place where they are, so one press will do.
    expect(offer.getByLabelText<HTMLInputElement>("Name").value).toBe("Office");
    await user.keyboard("{Enter}");
    await screen.findByText("3 devices share Office now.");
    expect(shareLogin.mock.calls).toEqual([[[expect.any(String), expect.any(String), "switch_office"], { name: "Office" }]]);
    await waitFor(() => expect(screen.queryByRole("region", { name: /with the same login/ })).toBeNull());
    expect((await row("sw-office")).textContent).toContain("read by eye-office with the login Office");
    expect((await row("Office")).textContent).toContain("Taken by ap-loft, sw-cellar, and sw-office");
  });

  test("sharing one, and changing it, works without a mouse and with a screen reader", async () => {
    document.documentElement.lang = "en"; // as in index.html
    const user = userEvent.setup();
    const { api } = await alike();
    renderSettings("/settings/switches", { api });
    const problems = async () =>
      (await axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"], rules: { "color-contrast": { enabled: false }, "target-size": { enabled: false }, "link-in-text-block": { enabled: false } } })).violations.flatMap((v) =>
        v.nodes.map((node) => `${v.id}: ${node.html}`),
      );
    /** Tab until something with this name has the focus. */
    const reach = async (name: string) => {
      for (let i = 0; i < 120; i++) {
        await user.tab();
        const at = document.activeElement!;
        if ((at.getAttribute("aria-label") ?? at.textContent)?.trim() === name) return;
      }
      throw new Error(`nobody gets to ${name} with Tab`);
    };
    await screen.findByRole("region", { name: "3 devices with the same login" });
    expect(await problems()).toEqual([]);
    await reach("Make it one login");
    await user.keyboard("{Enter}");
    expect(document.activeElement).toBe(await screen.findByLabelText("Name"));
    expect(await problems()).toEqual([]);
    // Escape closes it, and leads back.
    await user.keyboard("{Escape}");
    expect(document.activeElement!.textContent!.trim()).toBe("Make it one login");
    await user.keyboard("{Enter}");
    await screen.findByLabelText("Name");
    await user.keyboard("{Enter}");
    // What had the focus is gone. It goes to what has been done, so that it's read out.
    const said = await screen.findByText("3 devices share Office now.");
    await waitFor(() => expect(document.activeElement).toBe(said.closest("[role=status]")));
    await reach("Edit Office");
    await user.keyboard("{Enter}");
    await user.click(await screen.findByLabelText("Enter a new login"));
    expect(await problems()).toEqual([]);
  });

  test("one that has the same as a login is offered to join it", async () => {
    const user = userEvent.setup();
    const { api } = setUp();
    await api.createLogin("Office", office);
    renderSettings("/settings/switches", { api });
    const offer = within(await screen.findByRole("region", { name: "1 device with the same login" }));
    expect(offer.getByRole("heading").textContent).toBe("sw-office has the same login as Office");
    await user.click(offer.getByRole("button", { name: "Have it share the login" }));
    expect(offer.queryByLabelText("Name")).toBeNull();
    await user.click(offer.getByRole("button", { name: "Share the login" }));
    await screen.findByText("1 device shares Office now.");
  });

  test("changing one says for whom it counts, and keeps its credentials without new ones", async () => {
    const user = userEvent.setup();
    const { api } = await alike();
    const { same } = await api.logins();
    await api.shareLogin(same[0]!.switches.map((s) => s.id), { name: "Office" });
    const updateLogin = vi.fn(api.updateLogin);
    renderSettings("/settings/switches", { api: { ...api, updateLogin } });
    await user.click(await screen.findByRole("button", { name: "Edit Office" }));
    await user.type(await screen.findByLabelText("Name"), " 2{Enter}");
    await screen.findByText("Saved Office 2.");
    expect(updateLogin.mock.calls[0]!.slice(1)).toEqual(["Office 2", undefined, true, undefined]);

    await user.click(await screen.findByRole("button", { name: "Edit Office 2" }));
    await user.click(await screen.findByLabelText("Enter a new login"));
    expect(screen.getByText("Each device is read with the old login until the new one works there.")).toBeTruthy();
    // A community string never goes out next to SNMPv3, so that one counts at once.
    await user.click(screen.getByRole("radio", { name: "SNMPv2c" }));
    expect(screen.getByText("The old login isn't used any more once you save this one.")).toBeTruthy();
    await user.click(screen.getByRole("radio", { name: "SNMPv3" }));
    await user.type(screen.getByLabelText("Passphrase for authentication"), "first secret");
    await user.type(screen.getByLabelText("Passphrase for encryption"), "second secret");
    await user.click(screen.getByRole("button", { name: "Save the login" }));
    await waitFor(() => expect(updateLogin).toHaveBeenCalledTimes(2));
    await screen.findByText("Saved Office 2.");
    expect(updateLogin.mock.calls[1]![2]).toEqual({ ...office, authPassphrase: "first secret", privPassphrase: "second secret" });
    expect(document.body.innerHTML).not.toContain("secret\"");
  });

  test("one that's used can't be deleted, and one that isn't can", async () => {
    const user = userEvent.setup();
    const { api } = setUp();
    const { id } = await api.createLogin("Office", { ...office, user: "other" });
    await api.updateSwitch("switch_office", (await api.switches())[0]!.settings, { version: "login", id });
    await api.createLogin("Spare", { ...office, user: "third" });
    renderSettings("/settings/switches", { api });
    await user.click(await screen.findByRole("button", { name: "Delete Office" }));
    expect(screen.getByRole("group", { name: "Delete Office" }).textContent).toContain("sw-office takes it. Choose another login there first.");
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Delete the login" }).disabled).toBe(true);
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Delete Spare" }));
    await user.click(screen.getByRole("button", { name: "Delete the login" }));
    await screen.findByText("Spare is gone.");
  });

  test("a new one is added like the credentials of a switch", async () => {
    const user = userEvent.setup();
    const { api } = setUp();
    const createLogin = vi.fn(api.createLogin);
    renderSettings("/settings/switches", { api: { ...api, createLogin } });
    await user.click(await screen.findByRole("button", { name: "Add a login" }));
    await pick(user, "UniFi");
    await user.type(screen.getByLabelText("Name"), "Home");
    await user.type(screen.getByLabelText("User"), "reader");
    await user.type(screen.getByLabelText("Password"), "only secret{Enter}");
    await screen.findByText("Added Home.");
    expect(createLogin).toHaveBeenCalledWith("Home", { version: "v3", user: "reader", auth: "sha1", authPassphrase: "only secret", priv: "aes128", privPassphrase: "only secret" });
  });

  test("with one login there, a new switch takes it, and nobody asks for more", async () => {
    const user = userEvent.setup();
    const { api, createSwitch } = setUp();
    const { id } = await api.createLogin("Office", { ...office, user: "other" });
    renderSettings("/settings/switches/add", { api });
    const login = await screen.findByLabelText<HTMLSelectElement>("Login");
    expect([login.value, document.activeElement]).toEqual([id, login]);
    expect(screen.queryByLabelText("What is it?")).toBeNull();
    await user.type(screen.getByLabelText("Name"), "sw-new");
    await user.type(screen.getByLabelText("Address"), "192.0.2.12{Enter}");
    await waitFor(() => expect(createSwitch).toHaveBeenCalled());
    expect(createSwitch.mock.calls[0]![1]).toEqual({ version: "login", id });
  });

  test("with several, somebody has to choose, and it can have its own", async () => {
    const user = userEvent.setup();
    const { api, createSwitch } = setUp();
    for (const name of ["Office", "Barn"]) await api.createLogin(name, { ...office, user: name });
    renderSettings("/settings/switches/add", { api });
    const login = await screen.findByLabelText<HTMLSelectElement>("Login");
    expect([login.value, login.checkValidity()]).toEqual(["", false]);
    await user.selectOptions(login, "One of its own");
    await credentials(user);
    await user.type(screen.getByLabelText("Name"), "sw-new");
    await user.type(screen.getByLabelText("Address"), "192.0.2.12{Enter}");
    await waitFor(() => expect(createSwitch).toHaveBeenCalled());
    expect(createSwitch.mock.calls[0]![1]).toMatchObject({ version: "v3", user: "reader" });
  });

  test("a switch that takes one can move without it, and can get its own again", async () => {
    const user = userEvent.setup();
    const { api, updateSwitch } = setUp();
    const { id } = await api.createLogin("Office", { ...office, user: "other" });
    await api.updateSwitch("switch_office", (await api.switches())[0]!.settings, { version: "login", id });
    updateSwitch.mockClear();
    renderSettings("/settings/switches", { api });
    await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
    expect(screen.queryByLabelText("Enter a new login")).toBeNull();
    await user.type(await screen.findByLabelText("Address"), "0");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Saved sw-office.");
    expect(updateSwitch.mock.calls[0]![1].address).toBe("192.0.2.80");
    expect(updateSwitch.mock.calls[0]![2]).toBeUndefined();

    await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
    await user.selectOptions(await screen.findByLabelText("Login"), "One of its own");
    expect(screen.getByLabelText<HTMLInputElement>("Passphrase for authentication").required).toBe(true);
  });
});

describe("testing one", () => {
  test("says what can be read", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/switches");
    await user.click(await screen.findByRole("button", { name: "Test sw-office" }));
    await screen.findByText("It can be read.");
    const table = screen.getByRole("table", { name: "What was tried" });
    expect(within(table).getAllByRole("row").map((r) => r.textContent)).toContain("Neighbors that speak CDPThe device doesn't have it");
  });

  test("names are only text while it asks", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings();
    const name = "<b>core</b>\u202e";
    const switches = async () =>
      (await sample.switches()).map((s) => (s.settings.name === "sw-office" ? { ...s, poller: { ...s.poller!, name: "eye\u202e" }, settings: { ...s.settings, name } } : s));
    renderSettings("/settings/switches", { api: { ...sample, switches, testSwitch: () => new Promise(() => {}) } });
    await user.click(await screen.findByRole("button", { name: /^Test <b>core/ }));
    const status = (await screen.findByText(/That takes up to half a minute/)).closest("[role=status]")!;
    expect(status.textContent).toContain("is asking <b>core</b>");
    expect(status.textContent).not.toContain("\u202e");
  });

  test("says what's wrong, and tries again", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings();
    const testSwitch = vi.fn(sample.testSwitch);
    renderSettings("/settings/switches", { api: { ...sample, testSwitch } });
    await user.click(await screen.findByRole("button", { name: "Test sw-warehouse" }));
    await screen.findByText(/198\.51\.100\.8 doesn't answer/);
    await user.click(screen.getByRole("button", { name: "Test it again" }));
    await waitFor(() => expect(testSwitch).toHaveBeenCalledTimes(2));
  });
});

describe("suggestions", () => {
  test("fill in the form, and their text is only text", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/switches");
    const lab = await row("sw-lab");
    expect(lab.textContent).toContain("Says it's a switch: Northgate NX-24, version 7.4");
    expect(lab.textContent).toContain("Heard by sw-office on Gi1/0/23");
    expect(document.querySelector("main b")).toBeNull();
    expect(document.body.textContent).not.toContain("\u202e");
    await user.click(within(lab).getByRole("button", { name: "Add sw-lab" }));
    expect((await screen.findByLabelText<HTMLInputElement>("Name")).value).toBe("sw-lab");
    expect(screen.getByLabelText<HTMLInputElement>("Address").value).toBe("192.0.2.9");
  });

  test("are ready to be saved if it's certain where they are", async () => {
    const user = userEvent.setup();
    const { api, createSwitch } = setUp();
    renderSettings("/settings/switches", { api });
    await user.click(within(await row("sw-lab")).getByRole("button", { name: "Add sw-lab" }));
    await credentials(user);
    await user.click(screen.getByRole("button", { name: "Add the gear" }));
    await waitFor(() => expect(createSwitch).toHaveBeenCalled());
    expect(createSwitch.mock.calls[0]![0]).toMatchObject({ address: "192.0.2.9", spaceId: "aspace_main", eyeId: "eye_eye-office" });
  });

  test("leave the network and the eye to people if it isn't", async () => {
    const user = userEvent.setup();
    const { api, createSwitch } = setUp();
    renderSettings("/settings/switches", { api });
    await user.click(within(await row("sw-yard")).getByRole("button", { name: "Add sw-yard" }));
    const address = await screen.findByLabelText<HTMLInputElement>("Address");
    const [space, eye] = [screen.getByLabelText<HTMLSelectElement>("Address space"), screen.getByLabelText<HTMLSelectElement>("Read by")];
    expect([address.value, space.value, eye.value]).toEqual(["", "", ""]);
    const hint = (of: HTMLElement) => document.getElementById(of.getAttribute("aria-describedby")!)!.textContent;
    expect(hint(address)).toBe("It says that it's at 198.51.100.14 and 2001:db8:a::14.");
    expect(hint(space)).toBe("It was heard by eye-office, which serves several.");

    await user.type(address, "198.51.100.14");
    await credentials(user);
    const add = screen.getByRole("button", { name: "Add the gear" });
    await user.click(add);
    expect([space.checkValidity(), eye.checkValidity()]).toEqual([false, false]);
    await user.selectOptions(space, "lab");
    await user.click(add);
    expect([space.checkValidity(), eye.checkValidity()]).toEqual([true, false]);
    expect(createSwitch).not.toHaveBeenCalled(); // before both are chosen
    await user.selectOptions(eye, "eye-office at Office");
    await user.click(add);
    await waitFor(() => expect(createSwitch).toHaveBeenCalled());
    expect(createSwitch.mock.calls[0]![0]).toMatchObject({ address: "198.51.100.14", spaceId: "aspace_lab", eyeId: "eye_eye-office" });
  });

  test("say where the credentials go, before anybody sends them", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/switches");
    await user.click(within(await row("sw-lab")).getByRole("button", { name: "Add sw-lab" }));
    const warning = await screen.findByText(/^Anybody could have announced it/);
    expect(warning.textContent).toBe("Anybody could have announced it, and its login goes to 192.0.2.9, whoever that is.");
    // It's right above the button, and about what's in the form now.
    expect(warning.compareDocumentPosition(screen.getByRole("button", { name: "Add the gear" })) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await user.clear(screen.getByLabelText("Address"));
    expect(warning.textContent).toContain("goes to the address above, whoever that is");
    await user.type(screen.getByLabelText("Address"), "192.0.2.77");
    expect(warning.textContent).toContain("goes to 192.0.2.77, whoever");
    // Nobody else suggested the one that somebody types in.
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Add a single one" }));
    await screen.findByLabelText("Address");
    expect(screen.queryByText(/^Anybody could have announced it/)).toBeNull();
  });

  test("can be read by nobody, if somebody says so", async () => {
    const user = userEvent.setup();
    const { api, createSwitch } = setUp();
    renderSettings("/settings/switches", { api });
    await user.click(within(await row("sw-yard")).getByRole("button", { name: "Add sw-yard" }));
    await user.type(await screen.findByLabelText("Address"), "198.51.100.14");
    await user.selectOptions(screen.getByLabelText("Address space"), "lab");
    await user.selectOptions(screen.getByLabelText("Read by"), "Nobody, for now");
    await credentials(user);
    await user.click(screen.getByRole("button", { name: "Add the gear" }));
    await waitFor(() => expect(createSwitch).toHaveBeenCalled());
    expect(createSwitch.mock.calls[0]![0].eyeId).toBe("");
  });

  test("can be dismissed, and restored", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/switches");
    await user.click(await screen.findByRole("button", { name: "Leave out sw-lab" }));
    await screen.findByText("Left out (1)");
    await user.click(screen.getByText("Left out (1)"));
    await user.click(screen.getByRole("button", { name: "Restore sw-lab" }));
    await waitFor(() => expect(screen.queryByText("Left out (1)")).toBeNull());
  });
});

test("one that was never read can be deleted right away, and one with a history goes out of service first", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const [office] = await sample.switches();
  await sample.createSwitch({ ...office!.settings, name: "sw-typo", address: "192.0.2.99" }, { version: "v2c", community: "c", byVrf: {} });
  renderSettings("/settings/switches", { api: sample });
  await user.click(await screen.findByRole("button", { name: "Delete sw-typo" }));
  await user.click(screen.getByRole("button", { name: "Delete it" }));
  await screen.findByText("Deleted sw-typo.");
  expect(within(await row("sw-office")).queryByRole("button", { name: /^Delete/ })).toBeNull();

  await user.click(screen.getByRole("link", { name: "2 more are out of service" }));
  await user.click(await screen.findByRole("button", { name: "Delete sw-office-old" }));
  await user.click(screen.getByRole("button", { name: "Delete it" }));
  await screen.findByText("Deleted sw-office-old.");
});

test("a router says which addresses are waiting for it", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/switches");
  const warehouse = await row("sw-warehouse");
  await user.click(await within(warehouse).findByText("4 addresses are waiting for it"));
  expect((await within(warehouse).findByText(/Only the router knows who/)).textContent).toContain("sw-warehouse was last read 2 hours ago.");
  expect(within(await row("sw-office")).queryByText(/waiting/)).toBeNull();
});

test("hides the Approve MAC button on unrelated v2c errors", async () => {
  const sample = createSampleSettings();
  const list = await sample.switches();
  const unrelatedError = list.map((s) =>
    s.id === "switch_warehouse" ? { ...s, approvedMacs: ["00:00:5e:00:53:01"], macMismatch: false } : s,
  );
  renderSettings("/settings/switches", { api: { ...sample, switches: async () => unrelatedError } });
  const whUnrelated = await row("sw-warehouse");
  expect(within(whUnrelated).queryByRole("button", { name: /Approve.*MAC/ })).toBeNull();
});

test("approving and removing MAC addresses on a v2c switch", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const list = await sample.switches();

  const mismatch = list.map((s) =>
    s.id === "switch_warehouse"
      ? {
          ...s,
          state: "error" as const,
          message: "Its login isn't sent, because another MAC address, 00:00:5e:00:53:02, has its address now instead of the approved 00:00:5e:00:53:01. If that's still the same device, for example with new hardware, approve the new MAC address under Settings, Network gear, at this device. If not, find out what has its address.",
          approvedMacs: ["00:00:5e:00:53:01"],
          currentMac: "00:00:5e:00:53:02",
          macMismatch: true,
        }
      : s,
  );
  let current = mismatch;
  const approveSwitchMac = vi.fn(async (id: string, mac: string) => {
    const updated = {
      ...current.find((s) => s.id === id)!,
      approvedMacs: ["00:00:5e:00:53:01", mac],
      currentMac: mac,
      macMismatch: false,
      state: "ok" as const,
      message: "",
    };
    current = current.map((s) => (s.id === id ? updated : s));
    return updated;
  });
  const removeSwitchMac = vi.fn(async (id: string, mac: string) => {
    const updated = {
      ...current.find((s) => s.id === id)!,
      approvedMacs: current.find((s) => s.id === id)!.approvedMacs.filter((m) => m !== mac),
    };
    current = current.map((s) => (s.id === id ? updated : s));
    return updated;
  });
  renderSettings("/settings/switches", { api: { ...sample, switches: async () => current, approveSwitchMac, removeSwitchMac } });
  const warehouse = await row("sw-warehouse");
  expect(warehouse.textContent).toContain("00:00:5e:00:53:02");
  expect(warehouse.textContent).toContain("00:00:5e:00:53:01");
  // Cannot remove the only approved MAC before approving a replacement.
  expect(within(warehouse).queryByRole("button", { name: "Remove approved MAC 00:00:5e:00:53:01 from sw-warehouse" })).toBeNull();
  await user.click(within(warehouse).getByRole("button", { name: "Approve new MAC address sw-warehouse" }));
  expect(warehouse.textContent).toContain("SNMPv2c community string will be sent to 00:00:5e:00:53:02");
  await user.click(within(warehouse).getByRole("button", { name: "Approve new MAC address" }));
  await waitFor(() => expect(approveSwitchMac).toHaveBeenCalledWith("switch_warehouse", "00:00:5e:00:53:02"));
  await screen.findByText("Approved 00:00:5e:00:53:02 for sw-warehouse.");

  await user.click(await within(warehouse).findByRole("button", { name: "Remove approved MAC 00:00:5e:00:53:01 from sw-warehouse" }));
  await waitFor(() => expect(removeSwitchMac).toHaveBeenCalledWith("switch_warehouse", "00:00:5e:00:53:01"));
  await screen.findByText("Removed 00:00:5e:00:53:01 from sw-warehouse.");
});

test("when two devices answer for the address at once, the page says so and not replaced", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const list = await sample.switches();
  const dual = list.map((s) =>
    s.id === "switch_warehouse"
      ? {
          ...s,
          state: "error" as const,
          message: "Two devices are answering for this address at once (00:00:5e:00:53:01, 00:00:5e:00:53:02), so nothing was sent. Check why two devices share this address before approving another MAC address.",
          approvedMacs: ["00:00:5e:00:53:01"],
          currentMac: undefined,
          macMismatch: true,
        }
      : s,
  );
  renderSettings("/settings/switches", { api: { ...sample, switches: async () => dual } });
  const warehouse = await row("sw-warehouse");
  await user.click(within(warehouse).getByRole("button", { name: "Approve new MAC address sw-warehouse" }));
  expect(warehouse.textContent).toContain("Two devices are answering");
  expect(warehouse.textContent?.toLowerCase()).not.toContain("replaced");
});

test("when somebody else changes a switch first, it shows what's different and saves anyway", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let rev = "r1";
  const switches = async () => (await sample.switches()).map((s) => (s.id === "switch_office" ? { ...s, revision: rev } : s));
  const updateSwitch = vi.fn(async (...[id, settings, access, seen]: Parameters<typeof sample.updateSwitch>) => {
    if (seen !== rev) throw new ConnectError("somebody has changed this since you opened it", Code.Aborted);
    rev = "r3";
    return sample.updateSwitch(id, settings, access);
  });
  renderSettings("/settings/switches", { api: { ...sample, switches, updateSwitch } });
  await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
  const name = await screen.findByLabelText<HTMLInputElement>("Name");
  await user.clear(name);
  await user.type(name, "sw-office-mine");
  const current = (await sample.switches()).find((s) => s.id === "switch_office")!;
  await sample.updateSwitch("switch_office", { ...current.settings, carefulNeighbors: "never", ports: [{ name: "Gi1/0/48", treatAs: "uplink" }] });
  rev = "r2";
  await user.click(screen.getByRole("button", { name: "Save" }));
  const notice = (await screen.findByRole("alert")).textContent;
  expect(notice).toContain("Gi1/0/48: It leads to another switch");
  expect(notice).toContain("Ask for its neighborsNever");
  expect(name.value).toBe("sw-office-mine");
  await user.click(screen.getByRole("button", { name: "Save mine anyway" }));
  await screen.findByText("Saved sw-office-mine.");
  expect(updateSwitch.mock.calls.at(-1)![3]).toBe("r2");
});

test("when somebody else changes a login first, it shows what's different and saves anyway", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const created = await sample.createLogin("Office", { version: "v3", user: "reader", auth: "sha256", authPassphrase: "first secret", priv: "aes128", privPassphrase: "second secret" });
  let rev = "r1";
  const logins = async () => {
    const all = await sample.logins();
    return { ...all, all: all.all.map((l) => (l.id === created.id ? { ...l, revision: rev } : l)) };
  };
  const updateLogin = vi.fn(async (...[id, name, access, accepted, seen]: Parameters<typeof sample.updateLogin>) => {
    if (seen !== rev) throw new ConnectError("somebody has changed this since you opened it", Code.Aborted);
    rev = "r3";
    return sample.updateLogin(id, name, access, accepted);
  });
  renderSettings("/settings/switches", { api: { ...sample, logins, updateLogin } });
  await user.click(await screen.findByRole("button", { name: "Edit Office" }));
  const name = await screen.findByLabelText<HTMLInputElement>("Name");
  await user.clear(name);
  await user.type(name, "Office mine");
  await sample.updateLogin(created.id, "Office theirs", { version: "v3", user: "reader2", auth: "sha512", authPassphrase: "replacement auth phrase", priv: "aes256", privPassphrase: "replacement priv phrase" });
  rev = "r2";
  await user.click(screen.getByRole("button", { name: "Save the login" }));
  const notice = (await screen.findByRole("alert")).textContent;
  expect(notice).toContain("NameOffice theirs");
  expect(notice).toContain("SNMPv3 as reader2, sha512, aes256");
  expect(notice).not.toContain("replacement auth phrase");
  expect(notice).not.toContain("replacement priv phrase");
  expect(name.value).toBe("Office mine");
  await user.click(screen.getByRole("button", { name: "Save mine anyway" }));
  await screen.findByText("Saved Office mine.");
  expect(updateLogin.mock.calls.at(-1)![4]).toBe("r2");
});

test("why a login isn't sent leads to where that can be changed", async () => {
  const sample = createSampleSettings();
  const list = await sample.switches();
  const message = "Its login isn't sent, because nobody has let in its eye yet. Let the eye in under Settings, Eyes.";
  renderSettings("/settings/switches", { api: { ...sample, switches: async () => list.map((s) => (s.id === "switch_warehouse" ? { ...s, state: "error" as const, message } : s)) } });
  const warehouse = await row("sw-warehouse");
  expect(warehouse.textContent).toContain(`Can't be read: ${message}`);
  expect(within(warehouse).getByRole("link", { name: "Settings, Eyes" }).getAttribute("href")).toBe("/settings/eyes");
});

test("a MAC address can be approved for SNMPv3 too, and nobody is told of a community string there", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const list = await sample.switches();
  const approveSwitchMac = vi.fn(sample.approveSwitchMac);
  const now = list.map((s) => (s.id === "switch_office" ? { ...s, state: "error" as const, message: "Another device answers at its address.", currentMac: "00:00:5e:00:53:02", approvedMacs: [], macMismatch: true } : s));
  renderSettings("/settings/switches", { api: { ...sample, approveSwitchMac, switches: async () => now } });
  const office = await row("sw-office");
  expect(now.find((s) => s.id === "switch_office")!.access!.version).toBe("v3");
  await user.click(within(office).getByRole("button", { name: "Approve MAC address sw-office" }));
  expect(office.textContent).toContain("Until you remove this approval, whatever answers with this MAC address gets the device's login.");
  expect(office.textContent).not.toContain("community string");
  await user.click(within(office).getByRole("button", { name: "Approve MAC address" }));
  await waitFor(() => expect(approveSwitchMac).toHaveBeenCalledWith("switch_office", "00:00:5e:00:53:02"));
});

test("a switch behind a router was replaced, and is read on once somebody says so", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const list = await sample.switches();
  const switchReplaced = vi.fn(sample.switchReplaced);
  const message = "another device answers at its address";
  const now = list.map((s) => (s.id === "switch_office" ? { ...s, state: "error" as const, message, maybeReplaced: true } : s));
  renderSettings("/settings/switches", { api: { ...sample, switchReplaced, switches: async () => now } });
  expect(within(await row("sw-warehouse")).queryByRole("button", { name: "It was replaced sw-warehouse" })).toBeNull();
  const office = await row("sw-office");
  await user.click(within(office).getByRole("button", { name: "It was replaced sw-office" }));
  expect(office.textContent).toContain("Its login goes to whatever answers at 192.0.2.8 now.");
  await user.click(within(office).getByRole("button", { name: "It was replaced" }));
  await screen.findByText("sw-office is read again.");
  expect(switchReplaced).toHaveBeenCalledWith("switch_office");
});

test("other hardware may be at the address of a switch, and its entry says when that's decided", async () => {
  const sample = createSampleSettings();
  const list = await sample.switches();
  const decides = new Date();
  decides.setDate(decides.getDate() + 1);
  decides.setHours(0, 20, 0, 0);
  const now = list.map((s) => (s.id === "switch_office" ? { ...s, decides } : s.id === "switch_west" ? { ...s, decides: new Date(Date.now() - 60_000) } : s));
  renderSettings("/settings/switches", { api: { ...sample, switches: async () => now } });
  const says = "Other hardware may be at its address. Panoptes decides at the next reading";
  expect(within(await row("sw-office")).getByText((_, e) => e?.tagName === "P" && /^Other hardware may be at its address\. Panoptes decides at the next reading after 12:20\sAM\.$/.test(e.textContent ?? ""))).toBeTruthy();
  expect((await row("sw-west")).textContent).toContain(`${says}.`);
  expect((await row("sw-warehouse")).textContent).not.toContain(says);
});

describe("on the way from a community string to SNMPv3", () => {
  const mac = "00:00:5e:00:53:01";
  const show = async () => {
    const sample = createSampleSettings();
    const now = (await sample.switches()).map((s) =>
      s.id === "switch_office"
        ? { ...s, access: { ...s.access!, version: "v3", inUse: "v2c" }, state: "error" as const, message: "Another device answers at its address.", currentMac: "00:00:5e:00:53:02", approvedMacs: [mac], macMismatch: true }
        : s,
    );
    renderSettings("/settings/switches", { api: { ...sample, switches: async () => now } });
    return row("sw-office");
  };

  test("whoever approves a MAC address is told that the string goes there", async () => {
    const user = userEvent.setup();
    const office = await show();
    await user.click(within(office).getByRole("button", { name: "Approve new MAC address sw-office" }));
    expect(office.textContent).toContain("The SNMPv2c community string will be sent to 00:00:5e:00:53:02.");
    expect(office.textContent).not.toContain("the device's login");
  });

  test("the only approved one can't be removed, or the string would go to whoever has the address", async () => {
    expect(within(await show()).queryByRole("button", { name: `Remove approved MAC ${mac} from sw-office` })).toBeNull();
  });
});

test("the only approved MAC address can be removed for SNMPv3", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const mac = "00:00:5e:00:53:01";
  const devices = await sample.switches();
  const office = devices.find((d) => d.id === "switch_office")!;
  office.approvedMacs = [mac];
  const removeSwitchMac = vi.fn(async () => {
    office.approvedMacs = [];
    return office;
  });
  renderSettings("/settings/switches", { api: { ...sample, switches: async () => structuredClone(devices), removeSwitchMac } });
  const entry = await row("sw-office");
  const remove = await within(entry).findByRole("button", { name: `Remove approved MAC ${mac} from sw-office` });
  remove.focus();
  await user.keyboard("{Enter}");
  await screen.findByText(`Removed ${mac} from sw-office.`);
  expect(removeSwitchMac).toHaveBeenCalledWith("switch_office", mac);
  expect(entry.textContent).not.toContain("Approved MAC address");
});

test("the last suggestion stays while somebody types a login", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let open = (await sample.suggestions()).open.filter((s) => s.name === "sw-lab");
  const page = renderSettings("/settings/switches", { api: { ...sample, suggestions: async () => ({ open, dismissed: [] }) } });
  await user.click(await screen.findByRole("button", { name: "Add sw-lab" }));
  await screen.findByLabelText("Name");
  await credentials(user);
  open = [];
  await page.refresh();
  await screen.findByText(/^This is gone now/);
  expect(screen.getByLabelText<HTMLInputElement>("Passphrase for authentication").value).toBe("first secret");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByText("Found on your networks")).toBeNull());
});

test("the login shown in the conflict counts even before the page has caught up", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const [office] = await sample.switches();
  const login = (name: string) => sample.createLogin(name, { version: "v2c", community: "a secret", byVrf: {} });
  const x = await login("Original");
  const y = await login("Other");
  let after = false;
  let reads = 0;
  const switches = async () => {
    // The page refresh starts first. Only the form's own read has the change.
    if (after && ++reads === 1) return new Promise<NonNullable<typeof office>[]>(() => {});
    const current = after ? y : x;
    return [{ ...office!, revision: after ? "b" : "a", access: { ...current.access, login: { id: current.id, name: current.name } } }];
  };
  const updateSwitch = vi.fn<typeof sample.updateSwitch>().mockRejectedValue(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  renderSettings("/settings/switches", { api: { ...sample, switches, updateSwitch } });
  await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
  await screen.findByLabelText("Login");
  after = true;
  await user.click(screen.getByRole("button", { name: "Save" }));
  await user.click(await screen.findByRole("button", { name: "Save mine anyway" }));
  await waitFor(() => expect(updateSwitch).toHaveBeenCalledTimes(2));
  expect(updateSwitch.mock.calls[1]!.slice(2)).toEqual([{ version: "login", id: x.id }, "b"]);
});

test("a login being entered stays when somebody else saves the new address first", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const [one] = await sample.switches();
  const address = "192.0.2.80";
  let moved = false;
  const switches = async () => [moved ? { ...one!, settings: { ...one!.settings, address }, revision: "new" } : one!];
  const updateSwitch = vi.fn<typeof sample.updateSwitch>().mockRejectedValue(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  renderSettings("/settings/switches", { api: { ...sample, switches, updateSwitch } });
  await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
  await user.type(await screen.findByLabelText("Address"), "0");
  await user.type(screen.getByLabelText("Passphrase for authentication"), "first secret");
  await user.type(screen.getByLabelText("Passphrase for encryption"), "second secret");
  moved = true;
  await user.click(screen.getByRole("button", { name: "Save" }));
  const anyway = await screen.findByRole("button", { name: "Save mine anyway" });
  expect(screen.getByRole("alert").textContent).toContain("A new secret replaces the current one");
  expect(screen.getByLabelText<HTMLInputElement>("Passphrase for authentication").value).toBe("first secret");
  await user.click(anyway);
  await waitFor(() => expect(updateSwitch).toHaveBeenCalledTimes(2));
  expect(updateSwitch.mock.calls[1]![2]).toMatchObject({ authPassphrase: "first secret", privPassphrase: "second secret" });
});

test("new hardware at the address hides the eye and keeps the choice about asking for neighbors", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const [one] = await sample.switches();
  let displaced = false;
  const switches = async () => [displaced
    ? { ...one!, displaced: new Date(), settings: { ...one!.settings, eyeId: "" }, poller: undefined, collectors: [], revision: "new" }
    : { ...one!, collectors: one!.collectors.map((c) => c.method === "snmp_lldp" ? { ...c, message: "not asked, because this may restart it" } : c) }];
  const updateSwitch = vi.fn<typeof sample.updateSwitch>().mockRejectedValue(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  renderSettings("/settings/switches", { api: { ...sample, switches, updateSwitch } });
  await user.click(await screen.findByRole("button", { name: "Edit sw-office" }));
  await user.selectOptions(await screen.findByLabelText("Ask for its neighbors over LLDP"), "never");
  displaced = true;
  await user.click(screen.getByRole("button", { name: "Save" }));
  const anyway = await screen.findByRole("button", { name: "Save mine anyway" });
  expect(screen.queryByLabelText("Read by")).toBeNull();
  expect(screen.getByLabelText<HTMLSelectElement>("Ask for its neighbors over LLDP").value).toBe("never");
  await user.click(anyway);
  await waitFor(() => expect(updateSwitch).toHaveBeenCalledTimes(2));
  expect(updateSwitch.mock.calls[1]![1]).toMatchObject({ eyeId: "", carefulNeighbors: "never" });
});
