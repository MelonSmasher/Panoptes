// What the first page says when it couldn't ask everything. Somebody goes back to bed on "Nothing does right now".

import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import type { Auth } from "../../../auth/auth";
import { fakeAuth } from "../../../test/render";
import type { Event, MonitorApi } from "../../monitor/data/types";
import { createSampleSettings } from "../../settings/data/sample";
import type { SettingsApi } from "../../settings/data/types";
import type { SearchApi } from "../data/types";
import type { DataSource, VulnerabilityData } from "../data/vulnerabilities";
import { createSampleApi } from "../data/sample";
import { renderSearch } from "../testing";

const calm: Partial<SearchApi> = {
  search: async () => ({ parsed: { normalized: "", alternatives: [], errors: [], warnings: [] }, devices: 0, facets: [], hits: [], lastPage: 1, exportLimit: 1 }),
  occupancy: async () => ({ ranges: [], more: 0, offline: [], unwatched: [] }),
};
const quiet: Partial<MonitorApi> = { events: async () => ({ events: [], types: [] }) };
const fails = async () => {
  throw new ConnectError("no", Code.Internal);
};

async function look(search: Partial<SearchApi>, monitor: Partial<MonitorApi>, settings: Partial<SettingsApi> = {}, auth?: Auth) {
  renderSearch("/", { ...calm, ...search }, auth, undefined, { ...quiet, ...monitor }, settings);
  const section = await screen.findByRole("region", { name: "Needs a look" });
  await waitFor(() => expect(within(section).queryByText("Looking…")).toBeNull(), { timeout: 10_000 });
  return section.textContent;
}

test("nothing needs a look only if everything has answered", async () => {
  expect(await look({}, {})).toContain("Nothing does right now.");
});

test.each([
  ["the search", { search: fails }, {}, "devices likely affected by vulnerabilities that are exploited elsewhere and expired certificates"],
  ["the log", {}, { events: fails }, "what the log says"],
  ["the ranges", { occupancy: fails }, {}, "who is watching your ranges"],
] satisfies [string, Partial<SearchApi>, Partial<MonitorApi>, string][])("if %s doesn't answer, it says what's missing", async (_, search, monitor, what) => {
  const said = await look(search, monitor);
  expect(said).toContain(`There's no answer about ${what}.`);
  expect(said).not.toContain("Nothing does right now");
});

test("what's there is still shown, and that there may be more", async () => {
  const eye = { id: "e", name: "eye-lab" };
  const said = await look({ search: fails, occupancy: async () => ({ ranges: [], more: 0, unwatched: [], offline: [{ eye, site: { id: "s", name: "Lab" }, since: new Date(0) }] }) }, {});
  expect(said).toContain("eye-labIs offline");
  expect(said).toContain("This may not be all. There's no answer about");
});

const day = 86_400_000;
const north = { id: "north", name: "eye-north" };
const phones: Event[] = Array.from({ length: 200 }, (_, i) => ({ id: `p${i}`, type: "device.new", at: new Date(Date.now() - i * 60_000), baseline: false, device: { id: `phone${i}`, name: `phone-${i}` } }));
const foreign: Event = { id: "f", type: "dhcp.rogue_server", at: new Date(Date.now() - 6 * day), baseline: false, detail: { kind: "rogue_dhcp", server: "192.0.2.66", eye: north, interface: "eth0", cidr: "192.0.2.0/24", allowed: false } };
/** As the server does it: the newest that fit, 50 at once if nobody says how many. */
const log: Partial<MonitorApi> = {
  async events({ type, types = [], from, atOnce = 50 }, cursor = "0") {
    const found = [...phones, foreign].filter((e) => (!type || e.type === type) && (types.length === 0 || types.includes(e.type)) && (!from || e.at >= from));
    const end = Number(cursor) + atOnce;
    return { events: found.slice(Number(cursor), end), types: [], next: end < found.length ? String(end) : undefined };
  },
};

test("200 new devices don't push out a foreign DHCP server from six days ago", async () => {
  const [tank] = await Promise.all([createSampleApi().device("dev_02")]);
  const search: Partial<SearchApi> = { device: async (id) => ({ ...tank!, id, edits: { ...tank!.edits, known: false } }), count: async () => ({ devices: 200, facets: [] }) as unknown as Awaited<ReturnType<SearchApi["count"]>> };
  const dhcp: SettingsApi["dhcp"] = async () => [{ eye: north, site: { id: "s", name: "Office" }, interface: "eth0", cidrs: ["192.0.2.0/24"], learning: false, more: 0, servers: [{ server: "192.0.2.66", allowed: false, first: foreign.at, last: new Date() }] }];
  const said = await look(search, log, { dhcp });
  expect(said).toContain("192.0.2.66Is an unknown DHCP server on 192.0.2.0/24 at Office");
  // Three of them have a line, and that isn't all.
  expect(said).toContain("197 more devices turned up in the last 7 days");
});

test("a viewer hears of that server too, from the log", async () => {
  const viewer = fakeAuth({ signedIn: { username: "kit", role: "viewer" } });
  expect(await look({}, log, {}, viewer)).toContain("192.0.2.66Is an unknown DHCP server on 192.0.2.0/24");
});

test("what doesn't fit is counted, and one press away, and one of each kind comes before the second of any", async () => {
  const offline = Array.from({ length: 3 }, (_, i) => ({ eye: { id: `e${i}`, name: `eye-${i}` }, site: { id: "s", name: "Lab" }, since: new Date(0) }));
  const unwatched = offline.map(({ eye, site }) => ({ count: 1, ranges: [{ id: eye.id, cidr: "198.51.100.0/24", site, notWatched: { watchers: [{ who: eye, offline: true }] } }] }));
  const servers = (n: number) => ({ eye: north, site: { id: `s${n}`, name: `Branch ${n}` }, interface: `eth${n}`, cidrs: ["192.0.2.0/24"], learning: false, more: 0, servers: [0, 1, 2].map((i) => ({ server: `192.0.2.${3 * n + i}`, allowed: false, first: new Date(), last: new Date() })) });
  const said = await look({ occupancy: async () => ({ ranges: [], more: 0, offline, unwatched }) }, {}, { dhcp: async () => [servers(0), servers(1), servers(2)] });
  expect(said).toContain("4 more");
  const list = screen.getByRole("region", { name: "Needs a look" });
  const who = () => within(list).getAllByRole("listitem").map((li) => li.querySelector("strong")!.textContent);
  expect(who()).toEqual(["192.0.2.0", "eye-0", "192.0.2.1", "eye-1", "192.0.2.2", "eye-2", "192.0.2.3", "192.0.2.4"]);
  fireEvent.click(within(list).getByRole("button", { name: "4 more" }));
  expect(who()).toHaveLength(12);
});

test("without a search, more than eight affected devices are all looked at, and so is what's red above", async () => {
  const { vulnerabilities } = createSampleApi();
  const names = Array.from({ length: 120 }, (_, i) => ({ id: `v${i}`, name: `srv-${i}` }));
  // All were repaired, but for the last two that are asked.
  const bad = new Set(["v38", "strip"]);
  const api: Partial<SearchApi> = {
    vulnerabilities: async (id) => (bad.has(id) ? vulnerabilities("dev_02") : { ...(await vulnerabilities("dev_02")), exploitedPorts: undefined, found: [] }),
    occupancy: async () => ({ ranges: [{ id: "r", cidr: "192.0.2.0/24", site: { id: "s", name: "Lab" }, space: { id: "a", name: "lab" }, inUse: 1, isNew: 0, wrong: 1, gone: 0, parts: [], partPrefix: 32, marks: [{ part: 1, ip: "192.0.2.1", device: { id: "strip", name: "gw-1" }, wrong: true, isNew: false }] }], more: 0, offline: [], unwatched: [] }),
  };
  const kev: Partial<MonitorApi> = {
    async events({ types = [], atOnce = 50 }, cursor = "0") {
      const found = types.includes("vuln.kev") ? names.map((device, i): Event => ({ id: device.id, type: "vuln.kev", at: new Date(Date.now() - i), baseline: false, device })) : [];
      const end = Number(cursor) + atOnce;
      return { events: found.slice(Number(cursor), end), types: [], next: end < found.length ? String(end) : undefined };
    },
  };
  const said = await look(api, kev, {}, fakeAuth({ signedIn: { username: "sam", role: "admin", searchOff: true } }));
  expect(said).toContain("2 devicesAre likely affected by a vulnerability that's exploited elsewhere: gw-1 and srv-38");
  expect(said).toContain("This may not be all");
  expect(said).not.toContain("Nothing does right now");
});

test("three expired certificates have a line, and the others are counted", async () => {
  const { hits } = await createSampleApi().search({ query: "has_ssl:true", page: 1, pageSize: 1, facets: [] });
  const service = hits[0]!.services.find((s) => s.service.certificate)!;
  const old = { ...hits[0]!, services: [{ ...service, service: { ...service.service, certificate: { ...service.service.certificate!, expired: true } } }] };
  const three = [1, 2, 3].map((n) => ({ ...old, id: `d${n}` }));
  const said = await look({ search: async (request, signal) => ({ ...(await calm.search!(request, signal)), ...(request.query.startsWith("ssl") && { devices: 17, hits: three }) }) }, {});
  expect(said).toContain("14 more devices with an expired certificate");
});

test("it only speaks of the data about vulnerabilities if that's too old, and the notice about its sources is elsewhere", async () => {
  const notice = "This product uses the NVD API but is not endorsed or certified by the NVD.";
  const data = (days: number, more: Partial<DataSource> = {}): VulnerabilityData => ({ sources: ["nvd", "kev", "epss"].map((name) => ({ name, asOf: new Date(Date.now() - days * day), ...more })), attributions: [notice], exploitedWithoutSoftware: 31 }) as unknown as VulnerabilityData;
  const fresh = await look({ vulnerabilityData: async () => data(0) }, {});
  expect(fresh).toContain("Nothing does right now.");
  expect(fresh).not.toMatch(/NVD|CISA|EPSS/);
  cleanup();
  // The sources have had nothing newer for a few days.
  expect(await look({ vulnerabilityData: async () => data(9) }, {})).not.toMatch(/NVD|CISA|EPSS/);
  cleanup();
  await look({ vulnerabilityData: async () => data(31, { quiet: true }) }, {});
  await waitFor(() => expect(screen.getByRole("region", { name: "Needs a look" }).textContent).toContain("Exploited ones, from CISA's catalog: the newest is from 1 month ago"));
  cleanup();
  await look({ vulnerabilityData: async () => data(9, { old: true }) }, {});
  const section = screen.getByRole("region", { name: "Needs a look" });
  await waitFor(() => expect(section.textContent).toContain("Known vulnerabilities, from the NVD: this is from 9 days ago"));
  expect(section.textContent).not.toContain(notice);
});

test("if there was more than it could look through, it never says that nothing does", async () => {
  const { vulnerabilities } = createSampleApi();
  const many = Array.from({ length: 50 }, (_, i): Event => ({ id: `v${i}`, type: "vuln.kev", at: new Date(Date.now() - i), baseline: false, device: { id: `v${i}`, name: `srv-${i}` } }));
  // Those that were looked at have all been repaired.
  const said = await look(
    {
      vulnerabilities: async () => ({ ...(await vulnerabilities("dev_02")), exploitedPorts: undefined, found: [] }),
      occupancy: async () => ({ ranges: [{ id: "r", cidr: "192.0.2.0/24", site: { id: "s", name: "Lab" }, space: { id: "a", name: "lab" }, inUse: 1, isNew: 0, wrong: 0, gone: 0, parts: [], partPrefix: 32, marks: [] }], more: 0, offline: [], unwatched: [] }),
    },
    { events: async ({ types = [] }) => ({ events: types.includes("vuln.kev") ? many : [], types: [] }) },
    {},
    fakeAuth({ signedIn: { username: "sam", role: "admin", searchOff: true } }),
  );
  expect(said).toContain("This may not be all");
  expect(said).not.toContain("Nothing does right now");
});

test("a client secret that ends soon needs a look, for whoever can enter another one", async () => {
  const sample = createSampleSettings();
  const withEnd = (days: number, on = true): Partial<SettingsApi> => ({
    signIn: async () => {
      const all = await sample.signIn();
      return { ...all, directories: all.directories.map((d) => (d.settings.kind === "oidc" ? { ...d, on, settings: { ...d.settings, secretEnds: new Date(Date.now() + days * day).toISOString().slice(0, 10) } } : d)) };
    },
  });
  const urgent = () => document.querySelector(".lines__urgent")?.textContent ?? "";
  expect(await look({}, {}, withEnd(20))).toMatch(/Fernwood IDIts client secret ends on \w+ \d+/);
  expect(screen.getByRole("link", { name: "Fernwood ID" }).getAttribute("href")).toBe("/settings/sign-in");
  expect(urgent()).toBe("");
  cleanup();
  await look({}, {}, withEnd(7));
  expect(urgent()).toContain("Fernwood ID");
  cleanup();
  expect(await look({}, {}, withEnd(-1))).toMatch(/Its client secret ended on .*, so nobody can sign in through it/);
  for (const [settings, auth] of [[withEnd(31)], [withEnd(5, false)], [withEnd(5), fakeAuth({ signedIn: { role: "member" } })]] as const) {
    cleanup();
    expect(await look({}, {}, settings, auth)).not.toContain("client secret");
  }
});

test("27 networks behind silent routers are one line, and open to a list with where each leads", async () => {
  const site = { id: "s", name: "Harbor" };
  const ranges = Array.from({ length: 27 }, (_, i) => ({ id: `r${i}`, cidr: `10.0.${i}.0/24`, site, notWatched: { since: new Date(), watchers: [{ who: north, offline: false, why: "router" as const, address: `10.0.${i}.1` }] } }));
  expect(await look({ occupancy: async () => ({ ranges: [], more: 0, offline: [], unwatched: [{ count: 27, since: new Date(), ranges }] }) }, {})).toContain("27 networksAren't watched: their routers don't answer eye-north");
  const list = within(screen.getByRole("region", { name: "Needs a look" }));
  expect(list.getAllByRole("listitem")).toHaveLength(1);
  const button = list.getByRole("button", { name: "Show them" });
  expect(button.getAttribute("aria-expanded")).toBe("false");
  fireEvent.click(button);
  expect(list.getAllByRole("listitem")).toHaveLength(28);
  expect(list.getByRole("link", { name: "10.0.26.0/24" }).getAttribute("href")).toBe("/range/r26");
  expect(list.getByText("router 10.0.26.1")).toBeTruthy();
  fireEvent.click(list.getByRole("button", { name: "Hide them" }));
  expect(list.getAllByRole("listitem")).toHaveLength(1);
});
