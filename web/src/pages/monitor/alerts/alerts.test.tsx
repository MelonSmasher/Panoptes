import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleSettings } from "../../settings/data/sample";
import { createSampleApi } from "../../search/data/sample";
import { createSampleMonitor } from "../data/sample";
import type { Trigger } from "../data/types";
import { renderMonitor } from "../testing";
import { about } from "./about";

const button = (name: string) => screen.findByRole("button", { name });
/** What a line says, in the table or in the list of those that nobody is told about. */
const row = async (name: string) => (await button(name)).closest<HTMLElement>("tr, li")!;
const nobody = async () => within(await screen.findByRole("region", { name: "Nobody is told" })).getAllByRole("listitem").map((li) => li.textContent);

function withSubscribe() {
  const sample = createSampleMonitor();
  const subscribe = vi.fn(sample.subscribe);
  return { api: { ...sample, subscribe }, subscribe };
}

test("says who's told about what, and what's in the way", async () => {
  const user = userEvent.setup();
  renderMonitor("/monitor/alerts");
  const table = await screen.findByRole("table", { name: "Who's told" });
  // What's wrong with a channel is said once, and not in every line.
  expect(within(table).getAllByRole("columnheader").map((th) => th.textContent!.trim())).toEqual(["Alert", "Front desk", "Network room", "On call Nothing gets through"]);
  const cells = async (name: string) => [...(await row(name)).children].map((c) => c.textContent);
  await waitFor(async () => expect(await cells("New device")).toEqual(["New device", "Toldonly Office, without randomized devices", "Told", ""]));
  const conflict = await row("IP address conflict");
  expect(conflict.querySelectorAll(".alerts__mark")).toHaveLength(2);
  expect(conflict.querySelectorAll(".alerts__mark--broken")).toHaveLength(1);
  // Those that reach nobody are only names, below.
  expect(await nobody()).toContain("Device not seen any more");
  expect(await nobody()).not.toContain("New device");
  expect(screen.queryByRole("link", { name: "See events" })).toBeNull();
  await user.click(await button("New device"));
  const opened = within(screen.getByRole("group", { name: "New device" }));
  expect(opened.getByText(/^Something was seen for the first time/)).toBeTruthy();
  expect(opened.getByRole("link", { name: "See events" }).getAttribute("href")).toBe("/monitor/events?type=device.new");
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("group", { name: "New device" })).toBeNull();
  expect(document.activeElement).toBe(await button("New device"));
});

test("with many channels, each line names those that are told", async () => {
  const sample = createSampleMonitor();
  const { channels, triggers } = await sample.notifications();
  const many = Array.from({ length: 7 }, (_, i) => ({ ...channels[1]!, id: `c${i}`, settings: { ...channels[1]!.settings, name: `Room ${i}` } }));
  const told: Trigger[] = [{ ...triggers.find((t) => t.id === "new_device")!, to: many.map(({ id }) => ({ channelId: id, randomized: "digest" })) }];
  renderMonitor("/monitor/alerts", { api: { notifications: async () => ({ channels: many, triggers: told }) } });
  const table = await screen.findByRole("table", { name: "Who's told" });
  expect(within(table).getAllByRole("columnheader").map((th) => th.textContent)).toEqual(["Alert", "Who's told"]);
  expect(within(table).getAllByRole("listitem").map((li) => li.textContent!.trim())).toEqual(many.map((c) => c.settings.name));
});

test("one that's open stays where it is while somebody else changes who's told", async () => {
  const user = userEvent.setup();
  const { api } = withSubscribe();
  const page = renderMonitor("/monitor/alerts", { api });
  await user.click(await button("Device not seen any more"));
  await user.click(screen.getByLabelText("On call"));
  await api.subscribe("device_gone", [{ channelId: "channel_room", randomized: "digest" }]);
  await page.refresh();
  // The tick that nobody has saved yet is still there.
  expect(screen.getByLabelText<HTMLInputElement>("On call").checked).toBe(true);
  expect(await nobody()).toEqual(expect.arrayContaining([expect.stringMatching(/^Device not seen any more/)]));
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(async () => expect((await row("Device not seen any more")).tagName).toBe("TR"));
});

test("somebody can be told, only about some sites", async () => {
  const user = userEvent.setup();
  const { api, subscribe } = withSubscribe();
  renderMonitor("/monitor/alerts", { api });
  await user.click(await button("Device not seen any more"));
  await user.click(screen.getByLabelText("On call"));
  const details = within(screen.getByRole("group", { name: "On call" }));
  await user.selectOptions(details.getByLabelText("Where"), "Only at some sites");
  const save = screen.getByRole<HTMLButtonElement>("button", { name: "Save" });
  expect(save.disabled).toBe(true); // no site is chosen yet
  await user.click(details.getByLabelText("Lab"));
  await user.click(details.getByLabelText("Warehouse"));
  await user.selectOptions(details.getByLabelText("Devices with randomized addresses"), "Leave them out");
  await user.click(save);
  await screen.findByText("Device not seen any more: alerts go to On call.");
  expect(subscribe).toHaveBeenCalledWith("device_gone", [
    { channelId: "channel_hook", siteIds: ["site_lab", "site_warehouse"], randomized: "ignore" },
  ], undefined);
  await waitFor(async () => expect((await row("Device not seen any more")).textContent).toContain("only Lab and Warehouse, without randomized devices"));
});

test("leaving a channel out keeps the settings of the others", async () => {
  const user = userEvent.setup();
  const { api, subscribe } = withSubscribe();
  renderMonitor("/monitor/alerts", { api });
  await user.click(await button("New device"));
  await user.click(screen.getByLabelText("Network room"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(subscribe).toHaveBeenCalled());
  expect(subscribe.mock.calls[0]![1]).toEqual([{ channelId: "channel_mail", siteIds: ["site_office"], randomized: "ignore" }]);
});

test("conflicts aren't about whose address is randomized", async () => {
  const user = userEvent.setup();
  renderMonitor("/monitor/alerts");
  await user.click(await button("IP address conflict"));
  expect(screen.queryByLabelText("Devices with randomized addresses")).toBeNull();
});

test("a subscription whose sites are gone, and a trigger from a newer server, are still shown", async () => {
  const triggers: Trigger[] = [
    { id: "new_device", name: "New device", perDevice: true, to: [{ channelId: "channel_hook", siteIds: [], randomized: "digest" }] },
    { id: "cert_expiring", name: "Expiring certificate", perDevice: false, to: [] },
  ];
  const { channels } = await createSampleMonitor().notifications();
  renderMonitor("/monitor/alerts", { api: { notifications: async () => ({ channels, triggers }) } });
  expect((await row("New device")).textContent).toContain("Its sites are gone");
  expect(await nobody()).toEqual(["Expiring certificate"]);
});

test("without a channel, it leads to adding one", async () => {
  renderMonitor("/monitor/alerts", { api: createSampleMonitor({ empty: true }) });
  expect((await screen.findByRole("link", { name: "Add a channel" })).getAttribute("href")).toBe("/monitor/channels/add");
});

test("members only have Events and Updates, and Alerts redirects to Events", async () => {
  const app = renderMonitor("/monitor/alerts", { auth: fakeAuth({ signedIn: { role: "member" } }) });
  await screen.findByRole("heading", { level: 1, name: /^\d* ?events? since midnight$/ });
  expect(app.location()).toBe("/monitor/events");
  const monitor = screen.getByRole("navigation", { name: "Monitor" });
  expect(within(monitor).getAllByRole("link").map((link) => link.getAttribute("href"))).toEqual(["/monitor/events", "/monitor/updates"]);
});

test("an alert about ports needs some, and asks for each new device by itself", async () => {
  const user = userEvent.setup();
  const { api, subscribe } = withSubscribe();
  const switches = await createSampleSettings().switches();
  const idOf = (name: string) => switches.find((s) => s.settings.name === name)!.id;
  renderMonitor("/monitor/alerts", { api });
  expect((await row("New device on a port")).textContent).toContain("only Gi1/0/2 of");
  await user.click(await button("New device on a port"));
  await user.click(screen.getByLabelText("On call"));
  const details = within(screen.getByRole("group", { name: "On call" }));
  expect(details.getByLabelText<HTMLSelectElement>("Devices with randomized addresses").value).toBe("alert");
  const save = screen.getByRole<HTMLButtonElement>("button", { name: "Save" });
  expect(save.disabled).toBe(true);
  await user.selectOptions(await details.findByLabelText("Switch"), "sw-office");
  await details.findByRole("option", { name: "Gi1/0/2, storage rack" });
  expect(details.queryByRole("option", { name: /^Te1\/1\/1/ })).toBeNull(); // it leads to another switch
  await user.selectOptions(details.getByLabelText("Port"), "Gi1/0/3");
  await user.click(details.getByRole("button", { name: "Add the port" }));
  await user.selectOptions(details.getByLabelText("Switch"), "sw-warehouse");
  await user.click(details.getByRole("button", { name: "Add the port" }));
  await user.click(save);
  await waitFor(() => expect(subscribe).toHaveBeenCalled());
  const [trigger, to] = subscribe.mock.calls[0]!;
  expect(trigger).toBe("new_on_port");
  expect(to.find((s) => s.channelId === "channel_hook")).toEqual({
    channelId: "channel_hook",
    randomized: "alert",
    ports: [{ switchId: "dev_sw_office", infrastructureDeviceId: idOf("sw-office"), port: "Gi1/0/3" }, { switchId: "dev_sw_warehouse", infrastructureDeviceId: idOf("sw-warehouse"), port: "" }],
  });
  // What the other channel had is still there.
  expect(to.find((s) => s.channelId === "channel_room")!.ports).toHaveLength(2);
});

test("a port that leads to another switch says so where somebody chooses it", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  const data = await sample.switchPorts("dev_sw_office");
  renderMonitor("/monitor/alerts", { search: { ...sample, switchPorts: async () => ({ ...data, ports: data.ports.map((p) => (p.name === "Gi1/0/2" || p.name === "Gi1/0/3" ? { ...p, leadsOn: true, crowded: p.name === "Gi1/0/3" } : p)) }) } });
  await user.click(await button("New device on a port"));
  await user.click(screen.getByLabelText("On call"));
  const details = within(screen.getByRole("group", { name: "On call" }));
  await user.selectOptions(await details.findByLabelText("Switch"), "sw-office");
  await details.findByRole("option", { name: "Gi1/0/2, to a switch, storage rack" });
  expect(details.getByRole("option", { name: "Gi1/0/3, many devices" })).toBeTruthy();
});

test("roaming is left out unless somebody asks for it", async () => {
  const user = userEvent.setup();
  const { api, subscribe } = withSubscribe();
  renderMonitor("/monitor/alerts", { api });
  await user.click(await button("Device moved"));
  await user.click(screen.getByLabelText("On call"));
  const roaming = screen.getByLabelText<HTMLInputElement>("Also when a device goes from one access point to another");
  expect(roaming.checked).toBe(false);
  await user.click(roaming);
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(subscribe).toHaveBeenCalledWith("mac_moved", [{ channelId: "channel_hook", randomized: "digest", roaming: true }], undefined));
});

test("a subscription whose switches aren't read any more says so", async () => {
  const { channels } = await createSampleMonitor().notifications();
  const triggers: Trigger[] = [{ id: "new_on_port", name: "New device on a port", perDevice: true, hasPorts: true, to: [{ channelId: "channel_hook", randomized: "alert", ports: [] }] }];
  renderMonitor("/monitor/alerts", { api: { notifications: async () => ({ channels, triggers }) } });
  expect((await row("New device on a port")).textContent).toContain("Its switches aren't read any more");
});

test("each kind of alert says when it goes off", async () => {
  const { triggers } = await createSampleMonitor().notifications();
  expect(triggers.filter((trigger) => !trigger.ruleId && !about[trigger.id]).map((trigger) => trigger.id)).toEqual([]);
  expect(about.mac_conflict!.event).toBe("device.conflict");
});

test("if somebody else was first, it names the ports that they chose", async () => {
  const user = userEvent.setup();
  const { api } = withSubscribe();
  const refuse = () => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  renderMonitor("/monitor/alerts", { api: { ...api, subscribe: refuse } });
  await user.click(await button("New device on a port"));
  // As many as before, but others.
  await api.subscribe("new_on_port", [
    { channelId: "channel_room", randomized: "alert", ports: [{ switchId: "dev_sw_office", port: "Gi1/0/3" }, { switchId: "dev_sw_warehouse", port: "" }] },
  ]);
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toContain("on Gi1/0/3 of sw-office and all of sw-warehouse");
});

test("if somebody else added a new channel or site and chose it, the notice names it", async () => {
  const user = userEvent.setup();
  const { api } = withSubscribe();
  const settings = createSampleSettings();
  const refuse = () => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  renderMonitor("/monitor/alerts", { api: { ...api, subscribe: refuse }, settings });
  await user.click(await button("Device not seen any more"));
  const added = await api.createChannel(
    { name: "Night pager", enabled: true, target: { kind: "webhook", url: "https://hooks.example.com/night", plainHttp: false } },
    "secret-night-pager",
  );
  const site = await settings.createSite({ name: "Annex", spaceId: "aspace_main" });
  await api.subscribe("device_gone", [{ channelId: added.id, siteIds: [site.id], randomized: "digest" }]);
  await user.click(screen.getByRole("button", { name: "Save" }));
  const alert = (await screen.findByRole("alert")).textContent;
  expect(alert).toContain("Night pager");
  expect(alert).not.toContain(added.id);
  expect(alert).toContain("Annex");
  expect(alert).not.toContain(site.id);
});

test("if somebody else added a new switch and watched its port, the notice names it", async () => {
  const user = userEvent.setup();
  const { api } = withSubscribe();
  const settings = createSampleSettings();
  let extra = false;
  const switches = async () => {
    const base = await settings.switches();
    return extra ? [...base, { ...base[0]!, id: "sw_annex", deviceId: "dev_sw_annex", settings: { ...base[0]!.settings, name: "sw-annex" } }] : base;
  };
  const refuse = () => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  renderMonitor("/monitor/alerts", { api: { ...api, subscribe: refuse }, settings: { ...settings, switches } });
  await user.click(await button("New device on a port"));
  extra = true;
  await api.subscribe("new_on_port", [{ channelId: "channel_room", randomized: "alert", ports: [{ switchId: "dev_sw_annex", port: "Gi1/0/9" }] }]);
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toContain("on Gi1/0/9 of sw-annex");
});

test("a new watch is of the switch that was chosen, whichever device that is by now", async () => {
  const user = userEvent.setup();
  const { api, subscribe } = withSubscribe();
  const settings = createSampleSettings();
  let undone = false;
  const switches = async () => (await settings.switches()).map((s) => (undone && s.settings.name === "sw-office" ? { ...s, deviceId: "dev_other" } : s));
  const page = renderMonitor("/monitor/alerts", { api, settings: { ...settings, switches } });
  await user.click(await button("New device on a port"));
  await user.click(screen.getByLabelText("On call"));
  const details = within(screen.getByRole("group", { name: "On call" }));
  await user.selectOptions(await details.findByLabelText("Switch"), "sw-office");
  await user.click(details.getByRole("button", { name: "Add the port" }));
  undone = true;
  await page.refresh();
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(subscribe).toHaveBeenCalled());
  const chosen = (await settings.switches()).find((s) => s.settings.name === "sw-office")!;
  expect(subscribe.mock.calls[0]![1].find((s) => s.channelId === "channel_hook")!.ports).toEqual([{ switchId: chosen.deviceId, infrastructureDeviceId: chosen.id, port: "" }]);
});
