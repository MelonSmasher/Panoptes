import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { createSampleApi } from "../../search/data/sample";
import { createSampleMonitor } from "../data/sample";
import type { MonitorApi } from "../data/types";
import { renderMonitor } from "../testing";

const row = async (name: string) => (await screen.findByRole("heading", { level: 2, name })).closest("li")!;

function setUp(more: Partial<MonitorApi> = {}) {
  const sample = createSampleMonitor();
  const createRule = vi.fn(sample.createRule);
  const updateRule = vi.fn(sample.updateRule);
  const subscribe = vi.fn(sample.subscribe);
  return { api: { ...sample, createRule, updateRule, subscribe, ...more }, createRule, updateRule, subscribe };
}

test("the list says what each rule does, who's told, and what it found", async () => {
  renderMonitor("/monitor/rules");
  const renew = await row("Certificates to renew");
  await waitFor(() => expect(renew.textContent).toContain("Nobody is told"));
  expect(renew.textContent).toContain("Alerts every 7 days about whatever matches Certificates that expire soon");
  expect(renew.textContent).toContain("Ignores 192.0.2.1:443 in main");
  expect(renew.textContent).toContain("3 matches when it last looked, 2 minutes ago. Last alert 3 days ago");
  await waitFor(() =>
    expect(within(renew).getByRole("link", { name: "Certificates that expire soon" }).getAttribute("href")).toMatch(/^\/\?q=ssl\.cert\.expires/),
  );
  expect((await row("Cameras at the warehouse")).textContent).toContain("Alerts once about whatever starts to match");
});

test("a rule that can't see everything says so", async () => {
  const sample = createSampleMonitor();
  renderMonitor("/monitor/rules", { api: { rules: async () => (await sample.rules()).map((r) => ({ ...r, incomplete: r.id === "rule_cameras" ? 1 : 0 })) } });
  expect((await row("Cameras at the warehouse")).textContent).toContain("It may miss something: 1 device has more services than a search can see.");
  expect((await row("Certificates to renew")).textContent).not.toContain("It may miss");
});

test("a link to a rule leads to it", async () => {
  renderMonitor("/monitor/rules#rule_cameras");
  const cameras = await row("Cameras at the warehouse");
  await waitFor(() => expect(document.activeElement).toBe(cameras));
});

describe("making one", () => {
  test("from a search, with what matches now, and what to ignore about it", async () => {
    const user = userEvent.setup();
    const { api, createRule, subscribe } = setUp();
    renderMonitor("/monitor/rules/add?search=saved_remote", { api });
    // It's called what the search is called, until somebody calls it something else.
    expect((await screen.findByLabelText<HTMLInputElement>("Name")).value).toBe("Remote desktops");
    const preview = within(await screen.findByRole("region", { name: "What matches now" }));
    expect(preview.getByRole("status").textContent).toBe("9 services match now. Only new matches send an alert.");

    await user.click(preview.getByRole("button", { name: "Ignore 192.0.2.100:3389 in main" }));
    await waitFor(() => expect(preview.getByRole("status").textContent).toContain("8 services match now, and 1 more is ignored."));
    await user.type(screen.getByLabelText("Why 192.0.2.100:3389 in main is ignored"), "The jump host");
    await user.click(screen.getByText("How often to alert: once", { selector: "summary" }));
    await user.click(screen.getByLabelText("Again and again, for as long as it matches"));
    await user.selectOptions(screen.getByLabelText("How often about the same thing"), "Every 3 days");
    await user.click(await screen.findByLabelText("On call"));
    await user.click(screen.getByRole("button", { name: "Add the rule" }));
    await screen.findByText("Added Remote desktops.");

    expect(createRule).toHaveBeenCalledWith({
      name: "Remote desktops",
      searchId: "saved_remote",
      mode: "every_time",
      repeatHours: 72,
      enabled: true,
      ignored: [{ ip: "192.0.2.100", port: 3389, space: { id: "aspace_main", name: "main" }, note: "The jump host" }],
    });
    expect(subscribe).toHaveBeenCalledWith("rule_new-1", [{ channelId: "channel_hook", randomized: "digest" }], "none");
    await waitFor(async () => expect((await row("Remote desktops")).textContent).toContain("To On call."));
  });

  test("a double click ignores a match once", async () => {
    const user = userEvent.setup();
    const match = (ip: string) => ({ device: { id: ip, name: "" }, ip, service: { port: 22, transport: "tcp", protocol: "ssh" } });
    // The server hasn't answered yet when the second click comes, so the button is still there.
    const previewRule: MonitorApi["previewRule"] = async () => ({ services: true, matches: 2, ignored: 0, incomplete: 0, examples: [match("192.0.2.7"), match("2001:db8::7")] });
    const { api, createRule } = setUp({ previewRule });
    renderMonitor("/monitor/rules/add?search=saved_remote", { api });
    await user.dblClick(await screen.findByRole("button", { name: "Ignore 192.0.2.7:22" }));
    await user.dblClick(screen.getByRole("button", { name: "Ignore [2001:db8::7]:22" }));
    await user.click(screen.getByRole("button", { name: "Add the rule" }));
    await screen.findByText("Added Remote desktops.");
    expect(createRule.mock.calls[0]![0].ignored).toEqual([{ ip: "192.0.2.7", port: 22, note: "" }, { ip: "2001:db8::7", port: 22, note: "" }]);
  });

  test("the same address at another site is something else, unless it's ignored everywhere", async () => {
    const user = userEvent.setup();
    const at = (space: string) => ({ device: { id: space, name: space }, ip: "192.0.2.7", space: { id: space, name: space }, service: { port: 22, transport: "tcp", protocol: "ssh" } });
    const previewRule: MonitorApi["previewRule"] = async () => ({ services: true, matches: 2, ignored: 0, incomplete: 2, examples: [at("home"), at("lab")] });
    const { api, createRule } = setUp({ previewRule });
    renderMonitor("/monitor/rules/add?search=saved_remote", { api });
    await user.click(await screen.findByRole("button", { name: "Ignore 192.0.2.7:22 in lab" }));
    await user.click(screen.getByRole("button", { name: "Ignore 192.0.2.7:22 in home" }));
    expect(screen.getByRole("button", { name: "Remove 192.0.2.7:22 in lab" })).toBeTruthy();
    await user.type(screen.getByLabelText("Address to ignore, with or without a port"), "192.0.2.7:22{Enter}");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByText(/^It may miss something: 2 devices have more services/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Add the rule" }));
    await screen.findByText("Added Remote desktops.");
    const place = { ip: "192.0.2.7", port: 22, note: "" };
    expect(createRule.mock.calls[0]![0].ignored).toEqual([{ ...place, space: { id: "lab", name: "lab" } }, { ...place, space: { id: "home", name: "home" } }, place]);
  });

  test("an address can be ignored by hand, and Enter doesn't save the rule yet", async () => {
    const user = userEvent.setup();
    const { api, createRule } = setUp();
    renderMonitor("/monitor/rules/add?search=saved_remote", { api });
    const field = await screen.findByLabelText("Address to ignore, with or without a port");
    await user.type(field, "ws-cedar{Enter}");
    expect((await screen.findByRole("alert")).textContent).toContain("That isn't an address");
    await user.clear(field);
    await user.type(field, "192.0.2.102{Enter}");
    expect(screen.getByLabelText("Why 192.0.2.102 is ignored")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    await user.type(field, "192.0.2.102{Enter}");
    expect((await screen.findByRole("alert")).textContent).toBe("192.0.2.102 is ignored already.");
    await user.click(screen.getByRole("button", { name: "Remove 192.0.2.102" }));
    expect(screen.queryByLabelText("Why 192.0.2.102 is ignored")).toBeNull();
    expect(createRule).not.toHaveBeenCalled();
  });

  test("another search has other matches, and a name of its own", async () => {
    const user = userEvent.setup();
    renderMonitor("/monitor/rules/add?search=saved_remote");
    await user.selectOptions(await screen.findByLabelText("Search", { selector: "select" }), "Cameras at the warehouse");
    const preview = within(await screen.findByRole("region", { name: "What matches now" }));
    await waitFor(() => expect(preview.getByRole("status").textContent).toContain("3 devices match now"));
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Cameras at the warehouse");
  });

  test.each([
    ["ssh", true],
    ["service.text:ssh", false],
    ["ssh port:22", false],
    ["tag:camera", false],
  ])("a rule about %s says whether words made it one about devices: %s", async (query, says) => {
    const user = userEvent.setup();
    const search = createSampleApi();
    await search.save({ name: "Mine", description: "", query, shared: true, tile: false });
    renderMonitor("/monitor/rules/add", { search });
    await user.selectOptions(await screen.findByLabelText("Search", { selector: "select" }), "Mine");
    const preview = within(await screen.findByRole("region", { name: "What matches now" }));
    await waitFor(() => expect(preview.getByRole("status").textContent).toMatch(says || query.startsWith("tag") ? /device/ : /service/));
    if (says) await preview.findByText(/in front of the words to alert about each service/);
    else expect(preview.queryByText(/in front of the words to alert about each service/)).toBeNull();
  });

  test("that nobody could be told isn't a reason to make it twice", async () => {
    const user = userEvent.setup();
    const { api } = setUp({ subscribe: () => Promise.reject(new ConnectError("no", Code.Internal)) });
    renderMonitor("/monitor/rules/add?search=saved_remote", { api });
    await user.click(await screen.findByLabelText("On call"));
    await user.click(screen.getByRole("button", { name: "Add the rule" }));
    await screen.findByText("Added Remote desktops, but couldn't set who's told. Choose them under Alerts.");
  });

  test("a preview that fails says why, and the rule can still be saved", async () => {
    renderMonitor("/monitor/rules/add", { api: { previewRule: () => Promise.reject(new ConnectError("the search needs fixing", Code.FailedPrecondition)) } });
    expect((await screen.findByRole("alert")).textContent).toBe("The search needs fixing.");
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Add the rule" }).disabled).toBe(false);
  });
});

test("editing one keeps what isn't changed, and can turn it off", async () => {
  const user = userEvent.setup();
  const { api, updateRule } = setUp();
  renderMonitor("/monitor/rules", { api });
  await user.click(await screen.findByRole("button", { name: "Edit Certificates to renew" }));
  expect(screen.getByText("How often to alert: every 7 days", { selector: "summary" })).toBeTruthy();
  await user.click(await screen.findByLabelText("Turned on"));
  await user.click(screen.getByRole("button", { name: "Save the rule" }));
  await screen.findByText("Saved Certificates to renew.");
  expect(updateRule).toHaveBeenCalledWith("rule_expiring", {
    name: "Certificates to renew",
    searchId: "saved_expiring",
    mode: "every_time",
    repeatHours: 168,
    enabled: false,
    ignored: [{ ip: "192.0.2.1", port: 443, space: { id: "aspace_main", name: "main" }, note: "The gateway makes its own, and nobody checks it" }],
  }, undefined);
  expect((await row("Certificates to renew")).textContent).toContain("Turned off");
});

test("deleting one takes it off the alerts page too", async () => {
  const user = userEvent.setup();
  renderMonitor("/monitor/rules");
  await user.click(await screen.findByRole("button", { name: "Delete Certificates to renew" }));
  await user.click(screen.getByRole("button", { name: "Delete the rule" }));
  await screen.findByText("Deleted Certificates to renew.");
  await user.click(within(screen.getByRole("navigation", { name: "Monitor" })).getByRole("link", { name: "Alerts" }));
  await user.click(await screen.findByRole("button", { name: "Cameras at the warehouse" }));
  expect(screen.getByRole("group", { name: "Cameras at the warehouse" }).textContent).toContain("Something matches the rule of that name.");
  expect(screen.queryByRole("button", { name: "Certificates to renew" })).toBeNull();
});

test("what devices say about themselves is only text", async () => {
  const evil = "<img src=x onerror=alert(1)>\u202e";
  renderMonitor("/monitor/rules/add", {
    api: {
      previewRule: async () => ({
        services: true,
        matches: 1,
        ignored: 0,
        incomplete: 0,
        examples: [{ device: { id: "x", name: evil }, ip: "192.0.2.1", service: { port: 1, transport: "tcp", protocol: evil } }],
      }),
    },
  });
  await screen.findByRole("table", { name: "What matches now" });
  expect(document.querySelector("main img")).toBeNull();
  expect(document.body.innerHTML).not.toContain("\u202e");
});

function withReadings() {
  const search = createSampleApi();
  const count = search.count;
  search.count = (request, signal) => count({ ...request, query: "" }, signal);
  search.filters = async () => [{ name: "power", aliases: [], subject: "device", type: "keyword", example: "battery", values: ["battery"], comparable: false, facet: false, doc: "On battery" }];
  return search;
}

test("a reading preset with no shared searches saves only on confirmation", async () => {
  const user = userEvent.setup();
  const search = withReadings();
  const [saved] = await search.saved();
  search.saved = async () => [];
  search.save = vi.fn<typeof search.save>(async (settings) => ({ ...saved!, settings, normalized: settings.query, id: "saved_power" }));
  const { api, createRule } = setUp();
  createRule.mockImplementation(async (settings) => ({ ...(await api.rules())[0]!, settings }));
  renderMonitor("/monitor/rules/add?reading=power", { search, api });
  expect((await screen.findByLabelText<HTMLInputElement>("Name")).value).toBe("On battery");
  expect(screen.getByText(/first reading/)).toBeTruthy();
  expect(search.save).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Add the rule" }));
  await waitFor(() => expect(createRule).toHaveBeenCalledWith(expect.objectContaining({ name: "On battery", searchId: "saved_power" })));
  expect(search.save).toHaveBeenCalledWith(expect.objectContaining({ query: "power:battery", shared: true }));
});

test("reading presets switch the limit and supply without creating a search", async () => {
  const user = userEvent.setup();
  const search = withReadings();
  const save = vi.spyOn(search, "save");
  renderMonitor("/monitor/rules/add", { search });
  await user.click(await screen.findByLabelText("A disk is nearly full"));
  expect(screen.getByDisplayValue("90")).toBeTruthy();
  await user.click(screen.getByLabelText("Toner or ink is low"));
  await user.click(screen.getByLabelText("Ink"));
  expect(screen.getByDisplayValue("Ink below 15%")).toBeTruthy();
  await user.click(screen.getByLabelText("A battery backup has little time left"));
  expect(screen.getByLabelText("Alert below this many minutes left")).toBeTruthy();
  expect(screen.getByDisplayValue("10")).toBeTruthy();
  await user.click(screen.getByLabelText("Readings have stopped"));
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(save).not.toHaveBeenCalled();
});

test("a rule without readings has only the ordinary search", async () => {
  renderMonitor("/monitor/rules/add");
  await screen.findByLabelText("Search", { selector: "select" });
  expect(screen.queryByLabelText("A disk is nearly full")).toBeNull();
});

test("a disk preset reuses a shared search and explains current matches in its preview", async () => {
  const user = userEvent.setup();
  const search = withReadings();
  const [base] = await search.saved();
  search.saved = async () => [{ ...base!, settings: { ...base!.settings, shared: true, query: "volume:>=90" }, normalized: "volume:>=90" }];
  const save = vi.spyOn(search, "save");
  const { api, createRule } = setUp({ previewRule: async () => ({ services: false, matches: 1, ignored: 0, incomplete: 0, examples: [] }) });
  renderMonitor("/monitor/rules/add?reading=volume", { api, search });
  await user.click(await screen.findByLabelText("A saved search finds a match"));
  await screen.findByText(/Those send an alert too, if they still match/);
  await user.click(screen.getByLabelText("A disk is nearly full"));
  await user.click(screen.getByRole("button", { name: "Add the rule" }));
  await waitFor(() => expect(createRule).toHaveBeenCalledWith(expect.objectContaining({ searchId: base!.id })));
  expect(save).not.toHaveBeenCalled();
});

test("reading choices preview the size of the alert before saving", async () => {
  const search = withReadings();
  const count = search.count;
  search.count = async (request, signal) => ({ ...await count(request, signal), devices: request.query === "toner:<15" ? 12 : 0 });
  const { channels } = await createSampleMonitor().notifications();
  renderMonitor("/monitor/rules/add", { search, api: { notifications: async () => ({ channels: channels.slice(0, 1), triggers: [] }) } });
  expect((await screen.findByLabelText<HTMLInputElement>("A battery backup runs on battery")).checked).toBe(true);
  await userEvent.click(screen.getByLabelText("Toner or ink is low"));
  await screen.findByText(/12 devices match now/);
  expect(screen.getByText(/Those send an alert too, if they still match/)).toBeTruthy();
  expect(screen.getByLabelText("Alert below this percent left")).toBeTruthy();
  expect((await screen.findByLabelText<HTMLInputElement>(channels[0]!.settings.name)).checked).toBe(true);
  expect(screen.getByText("How often to alert: once", { selector: "summary" }).closest("details")!.open).toBe(false);
});

test("reading choices explain scope and link to the first channel", async () => {
  renderMonitor("/monitor/rules/add?reading=power", { search: withReadings(), api: { notifications: async () => ({ channels: [], triggers: [] }) } });
  await screen.findByText(/This watches all your battery backups/);
  expect(screen.getByText(/Nobody will get a message yet/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "Add a channel" }).getAttribute("href")).toBe("/monitor/channels/add");
});

test("a pending silence check is explained without reporting a broken rule", async () => {
  const sample = createSampleMonitor();
  const [rule] = await sample.rules();
  renderMonitor("/monitor/rules", { api: { rules: async () => [{ ...rule!, problem: "Waiting for readings to catch up" }] } });
  expect((await screen.findByText("Waiting for readings to catch up")).getAttribute("role")).toBe("status");
});

test("a reading rule can be saved without a preview while channels load", async () => {
  const search = withReadings();
  search.count = () => new Promise(() => {});
  renderMonitor("/monitor/rules/add", { search, api: { notifications: () => new Promise(() => {}) } });
  const submit = await screen.findByRole("button", { name: "Add the rule" }) as HTMLButtonElement;
  expect(submit.disabled).toBe(false);
  expect(screen.queryByText(/Nobody will get a message yet/)).toBeNull();
  await userEvent.click(screen.getByLabelText("A disk is nearly full"));
  await userEvent.clear(screen.getByLabelText("Alert at this percent full"));
  expect(submit.disabled).toBe(true);
});

test("the preview explains when an existing battery or overdue device alerts", async () => {
  const search = withReadings();
  const count = search.count;
  search.count = async (request, signal) => ({ ...await count(request, signal), devices: 1 });
  renderMonitor("/monitor/rules/add", { search });
  await screen.findByText(/Those send an alert too, if they still match/);
  await userEvent.click(screen.getByLabelText("Readings have stopped"));
  await screen.findByText(/Five missed readings trigger an alert/);
  await screen.findByText(/Those send an alert too, if they still match/);
});

test("without a rule, it says what one is for", async () => {
  renderMonitor("/monitor/rules", { api: { rules: async () => [] } });
  await screen.findByText(/Add one to be told what a saved search finds/);
});
