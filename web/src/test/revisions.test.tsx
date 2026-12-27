import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect";
import { act, cleanup, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { AddressService } from "../gen/panoptes/api/v1/address_pb";
import { AlertRuleService } from "../gen/panoptes/api/v1/alert_rule_pb";
import { DeviceService } from "../gen/panoptes/api/v1/device_pb";
import { EyeService } from "../gen/panoptes/api/v1/eye_pb";
import { InfrastructureService } from "../gen/panoptes/api/v1/infrastructure_pb";
import { NotificationService } from "../gen/panoptes/api/v1/notification_pb";
import { SavedSearchService } from "../gen/panoptes/api/v1/saved_search_pb";
import { ScanService } from "../gen/panoptes/api/v1/scan_pb";
import { SettingsService } from "../gen/panoptes/api/v1/settings_pb";
import { TagRuleService } from "../gen/panoptes/api/v1/tag_rule_pb";
import { WorkerService } from "../gen/panoptes/api/v1/worker_pb";
import { createSampleMonitor } from "../pages/monitor/data/sample";
import { serverApi as monitorServer } from "../pages/monitor/data/server";
import type { MonitorApi } from "../pages/monitor/data/types";
import { renderMonitor } from "../pages/monitor/testing";
import { addressServer } from "../pages/search/data/addressServer";
import { createSampleApi } from "../pages/search/data/sample";
import { serverApi as searchServer } from "../pages/search/data/server";
import type { SearchApi } from "../pages/search/data/types";
import { renderSearch } from "../pages/search/testing";
import { createSampleSettings } from "../pages/settings/data/sample";
import { serverApi as settingsServer } from "../pages/settings/data/server";
import type { ManagementNetworkSettings, SettingsApi } from "../pages/settings/data/types";
import { renderSettings } from "../pages/settings/testing";
import type { Rendered } from "./render";

type Got<Call> = Call extends (...args: never[]) => Promise<infer T> ? T : never;

/** One form, on a server where somebody else can be faster. */
interface Contested {
  show(): Rendered;
  /** The buttons that open it and save it. */
  open: string | RegExp;
  save: string;
  /** What to do in the form first, if it only sends a change. */
  first?: (user: ReturnType<typeof userEvent.setup>) => Promise<void>;
  /** Somebody else saves something. */
  theirs(): void;
  /** How often the page has read what's there. */
  reads(): number;
  /** What the form has sent: the revision, and everything else. */
  sent: { revision: unknown; rest: unknown[] }[];
}

/**
 * Has one call read what's there and another one change it, which takes the revision as its argument number at. as gives what was
 * read a revision, and makes something else of it once somebody has been faster.
 */
function contested<Api extends object, Read extends keyof Api, Change extends keyof Api>(
  api: Api, show: (api: Api) => Rendered, read: Read, change: Change, at: number, open: string | RegExp, save: string,
  as: (got: Got<Api[Read]>, revision: string, theirs: boolean) => Got<Api[Read]>, first?: Contested["first"],
): Contested {
  const call = (name: keyof Api) => api[name] as (...args: unknown[]) => Promise<unknown>;
  const sent: Contested["sent"] = [];
  let [revision, reads] = ["r1", 0];
  const between = {
    ...api,
    [read]: async (...args: unknown[]) => {
      reads++;
      return as((await call(read)(...args)) as Got<Api[Read]>, revision, revision !== "r1");
    },
    [change]: async (...args: unknown[]) => {
      // A draft has a number.
      const seen = typeof args[at] === "number" ? `r${args[at]}` : args[at];
      sent.push({ revision: seen, rest: args.toSpliced(at, 1) });
      if (seen !== revision) throw new ConnectError("somebody has changed this since you opened it", Code.Aborted);
      return call(change)(...args);
    },
  };
  return { show: () => show(between), open, save, first, theirs: () => (revision = "r2"), reads: () => reads, sent };
}

const monitor = <Read extends keyof MonitorApi, Change extends keyof MonitorApi>(path: string, ...rest: Rest<MonitorApi, Read, Change>) =>
  contested(createSampleMonitor(), (api) => renderMonitor(path, { api }), ...rest);
const search = <Read extends keyof SearchApi, Change extends keyof SearchApi>(path: string, ...rest: Rest<SearchApi, Read, Change>) =>
  contested(createSampleApi(), (api) => renderSearch(path, api), ...rest);
const settings = <Read extends keyof SettingsApi, Change extends keyof SettingsApi>(path: string, ...rest: Rest<SettingsApi, Read, Change>) =>
  contested(createSampleSettings(), (api) => renderSettings(path, { api }), ...rest);
type Rest<Api, Read extends keyof Api, Change extends keyof Api> = [read: Read, change: Change, at: number, open: string | RegExp, save: string, as: (got: Got<Api[Read]>, revision: string, theirs: boolean) => Got<Api[Read]>, first?: Contested["first"]];

/** Adds a network with gear, with everything that a form can say about it. */
async function manage(sample: SettingsApi, given: ManagementNetworkSettings) {
  const [one] = await sample.addNetworks({ login: { id: given.loginIds[0]! }, networks: [{ cidr: given.cidr, spaceId: given.spaceId }] });
  await sample.updateManagementNetwork(one!.id, given);
}

/** An interval that isn't one of the usual ones, which the list only has because it's set. */
const often = (theirs: boolean) => (theirs ? 60 : 47);

// An automatic tag isn't here: its button only works once something has been changed. It has a test of its own.
const forms: Record<string, () => Contested | Promise<Contested>> = {
  channel: () =>
    monitor("/monitor/channels", "notifications", "updateChannel", 3, "Edit On call", "Save the channel", (all, revision, theirs) => ({
      ...all, channels: all.channels.map((c) => ({ ...c, revision, settings: theirs ? { ...c.settings, name: "Theirs", enabled: !c.settings.enabled, target: { kind: "webhook", url: "https://theirs.example.com", plainHttp: true } } : c.settings })),
    })),
  "who's told": () =>
    monitor("/monitor/alerts", "notifications", "subscribe", 2, "Change Device not seen any more", "Save", (all, revision, theirs) => ({
      ...all, triggers: all.triggers.map((t) => ({ ...t, revision, to: theirs ? [{ channelId: all.channels[0]!.id, randomized: "ignore" }] : t.to })),
    })),
  "alert rule": () =>
    monitor("/monitor/rules", "rules", "updateRule", 2, "Edit Certificates to renew", "Save the rule", (all, revision, theirs) =>
      all.map((r) => ({ ...r, revision, settings: theirs ? { ...r.settings, name: "Theirs", enabled: !r.settings.enabled, repeatHours: 5 } : r.settings }))),
  "saved search": () =>
    search("/searches", "saved", "updateSaved", 2, "Edit Printers", "Save the search", (all, revision, theirs) =>
      all.map((s) => ({ ...s, revision, settings: theirs ? { name: "Theirs", description: "Theirs", query: "port:1", shared: !s.settings.shared, tile: !s.settings.tile } : s.settings }))),
  scans: () =>
    search("/device/dev_02/services", "scans", "updateScans", 2, "Change how it's scanned", "Save", (now, revision, theirs) => ({
      ...now, revision, settings: { off: theirs, everyHours: often(theirs), allPorts: theirs },
    })),
  DHCP: () =>
    search("/range/range_office", "rangeAddresses", "setDhcpPart", 2, "What DHCP gives out", "Save", (now, revision, theirs) => ({
      ...now, dhcpRevision: revision, dhcpPart: { spans: [{ first: "192.0.2.100", last: theirs ? "192.0.2.150" : "192.0.2.199" }], by: { id: "u1", name: "sam" }, at: new Date() },
    })),
  site: () =>
    settings("/settings/sites", "network", "updateSite", 2, "Edit Lab", "Save the site", (all, revision, theirs) => ({
      ...all, sites: all.sites.map((s) => ({ ...s, revision, name: theirs ? "Theirs" : s.name })),
    })),
  "address space": () =>
    settings("/settings/sites", "network", "updateSpace", 2, "Rename guest", "Rename it", (all, revision, theirs) => ({
      ...all, spaces: all.spaces.map((s) => ({ ...s, revision, name: theirs ? "Theirs" : s.name })),
    })),
  exclusion: () =>
    settings("/settings/exclusions", "network", "updateExclusion", 2, "Edit 192.0.2.250/32", "Save the exclusion", (all, revision, theirs) => ({
      ...all, exclusions: all.exclusions.map((x) => ({ ...x, revision, reason: theirs ? "Theirs" : x.reason })),
    })),
  range: () =>
    settings("/settings/ranges", "network", "updateRange", 2, "Edit 198.51.100.0/24", "Save the range", (all, revision, theirs) => ({
      ...all, ranges: all.ranges.map((r) => ({
        ...r, revision, settings: {
          ...r.settings, reach: r.settings.reach.kind === "attached" ? { ...r.settings.reach, sweepMinutes: often(theirs), interface: theirs ? "theirs0" : "eth0" } : r.settings.reach,
          reverseDns: theirs, portScan: !theirs, resolvers: theirs ? ["192.0.2.53"] : [], packetsPerSecond: theirs ? 7 : 0,
        },
      })),
    })),
  "common ports": () =>
    settings("/settings/ports", "network", "setCommonPorts", 2, "Edit Lab", "Save the list", (all, revision, theirs) => ({
      ...all, commonPorts: all.commonPorts.map((p) => ({ ...p, revision, tcp: theirs ? [1] : p.tcp, udp: theirs ? [2] : p.udp })),
    })),
  visitors: () =>
    settings("/settings/visitors", "visitors", "updateVisitors", 2, /^Edit/, "Save it", (all, revision, theirs) =>
      all.map((v) => ({ ...v, revision, vlans: theirs ? [7] : v.vlans, scan: theirs, askNames: theirs }))),
  eye: () =>
    settings("/settings/eyes/eye_eye-office", "eye", "updateEye", 2, "Edit eye-office", "Save the eye", (now, revision, theirs) => ({
      ...now, revision, name: theirs ? "Theirs" : now.name, routedPacketsPerSecond: theirs ? 7 : now.routedPacketsPerSecond,
    })),
  worker: () =>
    settings("/settings/workers", "workers", "updateWorker", 2, "Edit worker-office", "Save the worker", (all, revision, theirs) =>
      all.map((w) => ({ ...w, revision, name: theirs ? "Theirs" : w.name }))),
  switch: () =>
    settings("/settings/switches", "switches", "updateSwitch", 3, "Edit sw-office", "Save", (all, revision, theirs) =>
      all.map((s) => ({ ...s, revision, settings: { ...s.settings, name: theirs ? "Theirs" : s.settings.name, fdbMinutes: often(theirs) } }))),
  "login of printers and the like": () =>
    settings("/settings/snmp-logins", "singleLogins", "updateSingleLogin", 3, "Edit Printers", "Save the login", (all, revision, theirs) =>
      all.map((l) => ({ ...l, revision, devices: [], name: theirs && l.id === "single_printers" ? "Theirs" : l.name }))),
  role: () =>
    settings("/settings/people", "users", "setUserRole", 3, "Change role robin", "Change the role", (all, revision, theirs) =>
      all.map((u) => ({ ...u, revision, role: theirs && u.username === "robin" ? "admin" : u.role })), async (user) => user.click(screen.getByLabelText("Viewer"))),
  directory: () =>
    settings("/settings/sign-in", "signIn", "updateSignInDraft", 1, "Edit Fernwood, with a third server", "Save the draft", (all, revision, theirs) => ({
      ...all, drafts: all.drafts.map((d) => ({ ...d, revision: Number(revision.slice(1)), settings: theirs && d.settings.kind !== "oidc" ? { ...d.settings, servers: ["theirs.example.com"], base: "DC=theirs", groups: [], tries: 1 } : d.settings })),
    })),
  provider: () =>
    settings("/settings/sign-in", "signIn", "updateSignInDraft", 1, "Edit Partner login", "Save the draft", (all, revision, theirs) => ({
      ...all, drafts: all.drafts.map((d) => ({ ...d, revision: Number(revision.slice(1)), settings: theirs && d.settings.kind === "oidc" ? { ...d.settings, clientId: "theirs", scopes: ["theirs"], groups: [] } : d.settings })),
    })),
  login: async () => {
    const sample = createSampleSettings();
    await sample.createLogin("Core", { version: "v3", user: "reader", auth: "sha256", authPassphrase: "one of its own", priv: "aes128", privPassphrase: "another one" });
    return contested(sample, (api) => renderSettings("/settings/switches", { api }), "logins", "updateLogin", 4, "Edit Core", "Save the login", (now, revision, theirs) => ({
      ...now, all: now.all.map((l) => ({ ...l, revision, name: theirs ? "Theirs" : l.name })),
    }));
  },
  "management network": async () => {
    const sample = createSampleSettings();
    const login = await sample.createLogin("Core", { version: "v2c", community: "a secret", byVrf: {} });
    await manage(sample, { cidr: "192.0.2.0/24", spaceId: "", siteId: "", loginIds: [login.id], eyeIds: ["eye_eye-office"], sendsV2c: false });
    return contested(sample, (api) => renderSettings("/settings/switches", { api }), "managementNetworks", "updateManagementNetwork", 2, "Edit 192.0.2.0/24", "Save the network", (all, revision, theirs) =>
      all.map((n) => ({ ...n, revision, settings: { ...n.settings, cidr: theirs ? "192.0.2.128/25" : n.settings.cidr, sendsV2c: theirs } })));
  },
};

test.each(Object.keys(forms))("%s: whoever saves second is told, and then saves what's in their form", async (what) => {
  const user = userEvent.setup();
  const form = await forms[what]!();
  form.show();
  await user.click(await screen.findByRole("button", { name: form.open }));
  const save = await screen.findByRole("button", { name: form.save });
  await form.first?.(user);
  form.theirs();
  const before = form.reads();
  await user.click(save);
  const anyway = await screen.findByRole("button", { name: "Save mine anyway" });
  // The page is brought up to date too, once for the notice and once for itself. Nothing in the form may change by that.
  await waitFor(() => expect(form.reads()).toBeGreaterThanOrEqual(before + 2));
  await act(() => new Promise((resolve) => setTimeout(resolve, 20)));
  await user.click(anyway);
  await waitFor(() => expect(form.sent).toHaveLength(2));
  expect(form.sent.map(({ revision }) => revision)).toEqual(["r1", "r2"]);
  expect(form.sent[1]!.rest).toEqual(form.sent[0]!.rest);
});

// The page can be brought up to date long before anybody saves. What's sent then is still about what was opened.
test.each(Object.keys(forms))("%s: what a refresh has brought isn't sent", async (what) => {
  const user = userEvent.setup();
  const send = async (theirs: boolean) => {
    const form = await forms[what]!();
    const page = form.show();
    await user.click(await screen.findByRole("button", { name: form.open }));
    const save = await screen.findByRole("button", { name: form.save });
    await form.first?.(user);
    if (theirs) form.theirs();
    await page.refresh();
    await user.click(save);
    await waitFor(() => expect(form.sent).toHaveLength(1));
    if (theirs) await screen.findByRole("button", { name: "Save mine anyway" });
    cleanup();
    return form.sent[0]!;
  };
  const alone = await send(false);
  expect(alone.revision).toBe("r1");
  expect(await send(true)).toEqual(alone);
});

// The choices come from another request than what's set, so they can lack it. Then the first one mustn't take its place.
test.each([
  ["exclusions", "Edit 192.0.2.250/32", "Save the exclusion", "updateExclusion"],
  ["sites", "Edit Lab", "Save the site", "updateSite"],
  ["ranges", "Edit 198.51.100.0/24", "Save the range", "updateRange"],
  ["eyes/eye_eye-warehouse", "Edit eye-warehouse", "Save the eye", "updateEye"],
  ["workers", "Edit worker-office", "Save the worker", "updateWorker"],
  ["switches", "Edit sw-warehouse", "Save", "updateSwitch"],
  ["switches", "Edit 192.0.2.0/24", "Save the network", "updateManagementNetwork"],
] as const)("%s, %s: what's set stays, also if the lists don't have it yet", async (path, open, save, change) => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const login = await sample.createLogin("Shared", { version: "v2c", community: "a secret", byVrf: {} });
  if (change === "updateManagementNetwork") await manage(sample, { cidr: "192.0.2.0/24", siteId: "site_warehouse", spaceId: "aspace_main", loginIds: [login.id], eyeIds: ["eye_eye-warehouse"] });
  const send = async (lacking: boolean) => {
    const all = await sample.network();
    const other = { id: "site_first", name: "First", space: { id: "aspace_first", name: "First" } };
    const network = async () => (lacking ? { ...all, sites: path === "sites" ? all.sites : [other], spaces: [other.space] } : all);
    const eyes = async () => {
      const [first] = await sample.eyes();
      return lacking ? [{ ...first!, id: "eye_first", name: "First" }] : sample.eyes();
    };
    const logins = async () => (lacking ? { ...(await sample.logins()), all: [] } : sample.logins());
    const update = vi.fn((..._args: unknown[]) => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted)));
    renderSettings(`/settings/${path}`, { api: { ...sample, network, eyes, logins, [change]: update } });
    await user.click(await screen.findByRole("button", { name: open }));
    await user.click(await screen.findByRole("button", { name: save }));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    cleanup();
    return update.mock.calls[0]!;
  };
  const full = await send(false);
  expect(await send(true)).toEqual(full);
});

test("Cancel and Edit right after the notice open what somebody else has saved", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let theirs = false;
  let reads = 0;
  const network = async () => {
    const all = await sample.network();
    if (!theirs) return all;
    // The page asks first, and gets its answer later than the form does.
    if (++reads === 1) await new Promise((resolve) => setTimeout(resolve, 300));
    return { ...all, sites: all.sites.map((s) => (s.name === "Lab" ? { ...s, revision: "r2", name: "Theirs" } : s)) };
  };
  const updateSite = vi.fn<typeof sample.updateSite>().mockRejectedValue(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  renderSettings("/settings/sites", { api: { ...sample, network, updateSite } });
  await user.click(await screen.findByRole("button", { name: "Edit Lab" }));
  theirs = true;
  await user.click(screen.getByRole("button", { name: "Save the site" }));
  await screen.findByRole("button", { name: "Save mine anyway" });
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(screen.getByRole("button", { name: "Edit Theirs" }));
  expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Theirs");
});

// Each choice is made by the person at the keyboard. The other person then takes it out of the list.
// Read the actual controls after the refresh, and check the second request against them.
test.each([
  ["sites", "Edit Lab", "Save the site", "updateSite"],
  ["exclusions", "Edit 192.0.2.250/32", "Save the exclusion", "updateExclusion"],
  ["ranges", "Edit 198.51.100.0/24", "Save the range", "updateRange"],
  ["eyes/eye_eye-office", "Edit eye-office", "Save the eye", "updateEye"],
  ["workers", "Edit worker-office", "Save the worker", "updateWorker"],
  ["switches", "Edit sw-office", "Save", "updateSwitch"],
  ["switches", "Edit 192.0.2.0/24", "Save the network", "updateManagementNetwork"],
] as const)("%s, %s: chosen options survive a conflict and can still be changed", async (path, open, save, change) => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const login = await sample.createLogin("Shared", { version: "v2c", community: "a secret", byVrf: {} });
  const initial = await sample.createLogin("First", { version: "v2c", community: "another secret", byVrf: {} });
  // Within a network, a switch is in the list of that.
  if (change === "updateManagementNetwork") await manage(sample, { cidr: "192.0.2.0/24", siteId: "", spaceId: "", loginIds: [initial.id], eyeIds: ["eye_eye-office"] });
  let removed = false;
  const network = async () => {
    const all = await sample.network();
    return removed ? { ...all, sites: all.sites.slice(0, 1), spaces: all.spaces.slice(0, 1) } : all;
  };
  const logins = async () => {
    const result = await sample.logins();
    return removed ? { ...result, all: result.all.filter((l) => l.id !== login.id) } : result;
  };
  const update = vi.fn((..._args: unknown[]) => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted)));
  const page = renderSettings(`/settings/${path}`, { api: { ...sample, network, logins, [change]: update } });
  await user.click(await screen.findByRole("button", { name: open }));
  const button = await screen.findByRole("button", { name: save });
  const form = button.closest("form")!;
  const choices: Record<string, string> = {};
  const atFirst = new FormData(form);
  if (change === "updateSwitch") choices.login = login.id;
  if (change === "updateManagementNetwork") choices.logins = login.id;
  if (change === "updateWorker") {
    choices.spaces = "aspace_lab";
    choices.sites = "site_warehouse";
  } else choices.space = change === "updateSite" ? "aspace_main" : "aspace_lab";
  if (form.querySelector('[name="site"]')) choices.site = "site_warehouse";
  if (change === "updateRange") choices.site = "site_office";
  for (const [name, value] of Object.entries(choices)) {
    const select = form.querySelector<HTMLSelectElement>(`select[name="${name}"]`);
    if (select) await user.selectOptions(select, value);
    else await user.click(form.querySelector<HTMLInputElement>(`input[name="${name}"][value="${value}"]`)!);
  }
  removed = true;
  await user.click(button);
  const anyway = await screen.findByRole("button", { name: "Save mine anyway" });
  await page.refresh();
  const shown = new FormData(form);
  for (const [name, value] of Object.entries(choices)) expect(shown.getAll(name), name).toContain(value);
  await user.click(anyway);
  await waitFor(() => expect(update).toHaveBeenCalledTimes(2));
  const [, sent, access] = update.mock.calls[1]!;
  if (choices.site) expect(sent).toMatchObject({ siteId: shown.get("site") });
  if (choices.space) expect(sent).toMatchObject(change === "updateEye" ? { routedSpaceId: shown.get("space") } : { spaceId: shown.get("space") });
  if (choices.login) expect(access).toEqual({ version: "login", id: shown.get("login") });
  for (const name of ["logins", "spaces", "sites"] as const) {
    if (!choices[name]) continue;
    const key = { logins: "loginIds", spaces: "spaceIds", sites: "siteIds" }[name];
    const tick = form.querySelector<HTMLInputElement>(`input[name="${name}"][value="${choices[name]}"]`)!;
    expect(sent).toMatchObject({ [key]: expect.arrayContaining(shown.getAll(name)) });
    await user.click(tick);
    expect(tick.checked).toBe(false);
    await user.click(anyway);
    // A worker's sites are left out if they're what they were.
    await waitFor(() => expect({ [key]: atFirst.getAll(name), ...JSON.parse(JSON.stringify(update.mock.calls.at(-1)![1])) }).toMatchObject({ [key]: new FormData(form).getAll(name) }));
  }
});

test("the key for a DHCP server stays in the chosen address space when only one other is left", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let removed = false;
  const network = async () => {
    const all = await sample.network();
    return removed ? { ...all, spaces: all.spaces.slice(0, 1) } : all;
  };
  const page = renderSettings("/settings/dhcp", { api: { network } });
  await user.click(await screen.findByRole("button", { name: "Add a server that sends leases" }));
  const space = await screen.findByLabelText<HTMLSelectElement>("Address space of its networks");
  await user.selectOptions(space, "aspace_lab");
  removed = true;
  await page.refresh();
  expect(new FormData(screen.getByRole("button", { name: "Create the key" }).closest("form")!).get("space")).toBe("aspace_lab");
});

test("chosen options for an alert can still be unticked after the channel and site go", async () => {
  const user = userEvent.setup();
  const sample = createSampleMonitor();
  const settings = createSampleSettings();
  let removed = false;
  const notifications = async () => {
    const all = await sample.notifications();
    return removed ? { ...all, channels: all.channels.filter((c) => c.id !== "channel_hook") } : all;
  };
  const network = async () => {
    const all = await settings.network();
    return removed ? { ...all, sites: all.sites.filter((s) => s.id !== "site_lab") } : all;
  };
  const subscribe = vi.fn<typeof sample.subscribe>().mockRejectedValue(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  const page = renderMonitor("/monitor/alerts", { api: { notifications, subscribe }, settings: { network } });
  await user.click(await screen.findByRole("button", { name: "Change Device not seen any more" }));
  await user.click(screen.getByLabelText("On call"));
  await user.selectOptions(screen.getByLabelText("Where"), "some");
  await user.click(screen.getByLabelText("Lab"));
  removed = true;
  await user.click(screen.getByRole("button", { name: "Save" }));
  const anyway = await screen.findByRole("button", { name: "Save mine anyway" });
  await page.refresh();
  const shown = new FormData(anyway.closest("form")!);
  expect(shown.getAll("sites")).toEqual(["site_lab"]);
  expect(shown.getAll("channels")).toEqual(["channel_hook"]);
  await user.click(anyway);
  await waitFor(() => expect(subscribe).toHaveBeenCalledTimes(2));
  expect(subscribe.mock.calls[1]![1]).toMatchObject([{ channelId: shown.get("channels"), siteIds: shown.getAll("sites") }]);
  await user.click(screen.getByLabelText("On call"));
  await user.click(anyway);
  await waitFor(() => expect(subscribe.mock.calls[2]?.[1]).toEqual([]));
});

test("chosen options for a rule stay visible when the saved search disappears", async () => {
  const user = userEvent.setup();
  const sample = createSampleMonitor();
  const search = createSampleApi();
  let removed = false;
  const saved = async () => removed ? [] : search.saved();
  const updateRule = vi.fn<typeof sample.updateRule>().mockRejectedValue(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  const page = renderMonitor("/monitor/rules", { api: { ...sample, updateRule }, search: { ...search, saved } });
  await user.click(await screen.findByRole("button", { name: "Edit Certificates to renew" }));
  await user.selectOptions(await screen.findByLabelText("Search", { selector: "select" }), "saved_cameras");
  removed = true;
  await user.click(screen.getByRole("button", { name: "Save the rule" }));
  const anyway = await screen.findByRole("button", { name: "Save mine anyway" });
  await page.refresh();
  expect(screen.getByLabelText<HTMLSelectElement>("Search", { selector: "select" }).value).toBe("saved_cameras");
  await user.click(anyway);
  await waitFor(() => expect(updateRule.mock.calls[1]?.[1].searchId).toBe("saved_cameras"));
});

test("the page reads each revision from the server, and sends it back with the change", async () => {
  const sent: Record<string, string> = {};
  /** Answers a change with nothing but what was sent, and notes its revision. */
  const change = <Answer,>(what: string, answer: Answer) => (request: { revision: string }) => {
    sent[what] = request.revision;
    return answer;
  };
  const transport = createRouterTransport(({ service }) => {
    service(NotificationService, {
      getNotifications: () => ({ channels: [{ channelId: "c", revision: "channel", settings: { kind: { case: "slack", value: {} } } }], triggers: [{ trigger: "device_gone", revision: "told" }] }),
      updateChannel: change("channel", { channel: { settings: { kind: { case: "slack" as const, value: {} } } } }),
      setSubscriptions: change("told", {}),
    });
    service(AlertRuleService, { listAlertRules: () => ({ rules: [{ revision: "rule" }] }), updateAlertRule: change("rule", { rule: {} }) });
    service(SavedSearchService, { listSavedSearches: () => ({ searches: [{ revision: "search" }] }), updateSavedSearch: change("search", { search: {} }) });
    service(DeviceService, { getDevice: () => ({ device: { edits: { revision: "device" } } }), updateDevice: change("device", { device: {} }) });
    service(ScanService, { getDeviceScans: () => ({ settingsRevision: "scans" }), updateScanSettings: change("scans", {}) });
    service(AddressService, { listRangeAddresses: () => ({ dhcpRevision: "dhcp" }), setDhcpPart: change("dhcp", {}) });
    service(SettingsService, {
      getSettings: () => ({
        sites: [{ revision: "site" }], addressSpaces: [{ revision: "space" }], exclusions: [{ revision: "exclusion" }], ranges: [{ revision: "range", settings: {} }], commonPorts: [{ revision: "ports" }],
        attachedDefaults: {}, routedDefaults: {},
      }),
      listVisitorNetworks: () => ({ networks: [{ revision: "visitors" }] }),
      updateSite: change("site", { site: {} }),
      updateAddressSpace: change("space", { addressSpace: {} }),
      updateExclusion: change("exclusion", { exclusion: {} }),
      updateRange: change("range", { range: { settings: {} } }),
      updateVisitorNetwork: change("visitors", { network: {} }),
      setCommonPorts: change("ports", {}),
    });
    service(EyeService, { getEye: () => ({ eye: { revision: "eye" } }), updateEye: change("eye", { eye: {} }) });
    service(WorkerService, { listWorkers: () => ({ workers: [{ revision: "worker" }] }), updateWorker: change("worker", { worker: {} }) });
    service(TagRuleService, { listTagRules: () => ({ rules: [{ revision: "tag" }] }), updateTagRule: change("tag", {}) });
    service(InfrastructureService, {
      listInfrastructureDevices: () => ({ devices: [{ revision: "switch", settings: {} }] }),
      listSnmpLogins: () => ({ logins: [{ revision: "login" }] }),
      listManagementNetworks: () => ({ networks: [{ revision: "management", settings: {} }] }),
      updateInfrastructureDevice: change("switch", { device: { settings: {} } }),
      updateSnmpLogin: change("login", { login: {} }),
      updateManagementNetwork: change("management", { network: { settings: {} } }),
      listSingleSnmpLogins: () => ({ logins: [{ revision: "single", access: {} }] }),
      updateSingleSnmpLogin: change("single", { login: { access: {} } }),
    });
  });
  const [about, find, ranges, set] = [monitorServer(transport), searchServer(transport), addressServer(transport), settingsServer(transport)];

  const { channels, triggers } = await about.notifications();
  await about.updateChannel("c", { name: "", enabled: true, target: { kind: "webhook", url: "", plainHttp: false } }, undefined, channels[0]!.revision);
  await about.subscribe("device_gone", [], triggers[0]!.revision);
  await about.updateRule("r", { name: "", searchId: "", mode: "new", repeatHours: 0, enabled: true, ignored: [] }, (await about.rules())[0]!.revision);

  await find.updateSaved("s", { name: "", description: "", query: "", shared: false, tile: false }, (await find.saved())[0]!.revision);
  await find.update("d", { notes: "", revision: (await find.device("d")).edits.revision });
  await find.updateScans("d", { off: false, everyHours: 0, allPorts: false }, (await find.scans("d")).revision);
  await ranges.setDhcpPart("r", [], (await ranges.rangeAddresses("r")).dhcpRevision);

  const network = await set.network();
  await set.updateSite("s", { name: "", spaceId: "" }, network.sites[0]!.revision);
  await set.updateSpace("a", "", network.spaces[0]!.revision);
  await set.updateExclusion("x", { cidr: "", spaceId: "", reason: "" }, network.exclusions[0]!.revision);
  await set.updateRange("r", network.ranges[0]!.settings, network.ranges[0]!.revision);
  await set.setCommonPorts("s", { tcp: [], udp: [] }, network.commonPorts[0]!.revision);
  await set.updateVisitors("v", { vlans: [], scan: false, askNames: false }, (await set.visitors())[0]!.revision);
  await set.updateEye("e", { name: "", siteId: "", routedSpaceId: "", routedPacketsPerSecond: 0 }, (await set.eye("e")).revision);
  await set.updateWorker("w", { name: "", spaceIds: [], siteIds: [] }, (await set.workers())[0]!.revision);
  await set.updateTagRule("t", { tag: "", query: "", enabled: true }, (await set.tagRules())[0]!.revision);
  const [device] = await set.switches();
  await set.updateSwitch("s", device!.settings, undefined, device!.revision);
  await set.updateLogin("l", "", undefined, false, (await set.logins()).all[0]!.revision);
  const [managed] = await set.managementNetworks();
  await set.updateManagementNetwork("m", managed!.settings, managed!.revision);

  await set.updateSingleLogin("p", "", undefined, (await set.singleLogins())[0]!.revision);

  const all = ["single", "channel", "told", "rule", "search", "device", "scans", "dhcp", "site", "space", "exclusion", "range", "ports", "visitors", "eye", "worker", "tag", "switch", "login", "management"];
  expect(sent).toEqual(Object.fromEntries(all.map((what) => [what, what])));
});
