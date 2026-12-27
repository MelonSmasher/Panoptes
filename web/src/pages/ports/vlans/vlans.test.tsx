import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { fakeAuth, page, renderApp } from "../../../test/render";
import { createSampleMap } from "../../map/data/sample";
import { MapApiProvider } from "../../map/data/source";
import "../../search/testing"; // for what jsdom lacks
import { createSamplePorts } from "../data/sample";
import { PortsApiProvider } from "../data/source";
import type { PortsApi, Vlan } from "../data/types";
import PortsPage from "../PortsPage";
import VlansPage from "./VlansPage";

function renderVlans(at: string, overrides: Partial<PortsApi> = {}, { full = false, empty = false, role = "admin" as "admin" | "viewer" } = {}) {
  const api: PortsApi = { ...createSamplePorts({ full, empty }), ...overrides };
  const provide = (Page: React.ComponentType) => () => (
    <MapApiProvider value={createSampleMap({ full, empty })}>
      <PortsApiProvider value={api}>
        <Page />
      </PortsApiProvider>
    </MapApiProvider>
  );
  return renderApp([page("/ports", provide(PortsPage)), page("/ports/vlans", provide(VlansPage))], { at, auth: fakeAuth({ signedIn: { role } }) });
}

const vlan = (id: number, more: Partial<Vlan> = {}): Vlan => ({ id, names: [], moreNames: 0, wifiNames: [], moreWifiNames: 0, networks: [], moreNetworks: 0, untaggedPorts: 0, taggedPorts: 0, switches: 1, devices: 0, query: "", ...more });
const some = [
  vlan(10, { names: ["staff"], untaggedPorts: 40, switches: 3, devices: 1200, query: "vlan:10" }),
  vlan(30, { names: ["Guests", "guest", "VLAN0030"], moreNames: 4, untaggedPorts: 1, taggedPorts: 12, switches: 12, devices: 1, query: "vlan:30" }),
  vlan(77, { switches: 0, devices: 3, query: "vlan:77" }),
  vlan(99, { names: ["Old"], taggedPorts: 2 }),
  vlan(301),
];
const only = (list: Vlan[]): Partial<PortsApi> => ({ vlans: async () => list });

const heading = (name: RegExp | string) => screen.findByRole("heading", { level: 1, name });
const lines = () => within(screen.getByRole("table", { name: "VLANs" })).getAllByRole("row").slice(1).map((row) => [...row.children].slice(0, -1).map((c) => c.textContent)); // the last one asks what if it's off

test("every VLAN has its names, who's in it, and on how many ports and switches it is", async () => {
  renderVlans("/ports/vlans?who=all", only(some));
  await heading("5 VLANs");
  expect(lines()).toEqual([
    ["10", "staff", "1,200 devices", "40 ports untagged", "3 switches"],
    ["30", "Guests also guest, VLAN0030 and 4 more", "1 device", "13 ports 1 untagged, 12 tagged", "12 switches"],
    ["77", "No name", "3 devices", "On no port", "None tells of it"],
    ["99", "Old", "Nobody there", "2 ports tagged", "1 switch"],
    ["301", "No name", "Nobody there", "On no port", "1 switch"],
  ]);
  // From here to who's in it, and to the ports.
  expect(screen.getByRole("link", { name: "1 device in VLAN 30" }).getAttribute("href")).toBe("/?q=vlan%3A30");
  expect(screen.getByRole("link", { name: "13 ports with VLAN 30" }).getAttribute("href")).toBe("/ports?vlan=30");
});

test("starts with those that somebody is in, and the others are one click away", async () => {
  const user = userEvent.setup();
  const { location } = renderVlans("/ports/vlans", only(some));
  await heading("3 VLANs with somebody there");
  expect(lines().map(([id]) => id)).toEqual(["10", "30", "77"]);
  await user.click(await screen.findByRole("button", { name: "2 with nobody there" }));
  await heading("2 VLANs with nobody there");
  expect(location()).toBe("/ports/vlans?who=nobody");
  expect(lines()).toEqual([
    ["99", "Old", "2 ports tagged", "1 switch"],
    ["301", "No name", "On no port", "1 switch"],
  ]);
  expect(screen.queryByRole("columnheader", { name: "Devices now" })).toBeNull();
  // What it's compared with stays.
  expect(screen.getByRole("button", { name: "3 with somebody there" })).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "2 with nobody there" }));
  await heading("5 VLANs");
  expect(location()).toBe("/ports/vlans?who=all");
});

test("finds one by the start of its number, or by any of its names", async () => {
  const user = userEvent.setup();
  const { location } = renderVlans("/ports/vlans?find=30", only(some));
  await heading("2 VLANs, with “30”");
  expect(lines().map(([id]) => id)).toEqual(["30", "301"]);
  const field = screen.getByRole("searchbox", { name: "Find a VLAN" });
  await user.clear(field);
  await user.type(field, "GUEST");
  await heading("1 VLAN, with “GUEST”");
  expect(location()).toBe("/ports/vlans?find=GUEST");
  await user.clear(field);
  await user.type(field, "nothing like it");
  await screen.findByRole("heading", { name: "No VLAN is like that" });
  await user.click(screen.getByRole("button", { name: "Show every VLAN" }));
  await heading("5 VLANs");
});

test("each name has its own network beside it, and is found by an address in that", async () => {
  const user = userEvent.setup();
  renderVlans("/ports/vlans", only([
    vlan(10, { names: ["staff", "clients"], networks: [{ cidr: "192.0.2.0/24", name: "" }] }),
    vlan(30, { names: ["guests"], networks: [{ cidr: "10.30.0.0/16", name: "" }, { cidr: "10.31.0.0/16", name: "guests" }] }),
    vlan(99, { names: ["Old", "older"] }),
    vlan(4001, { names: ["xlink", "ylink", "zlink", "far"], moreNames: 2, networks: [{ cidr: "198.51.100.16/29", name: "xlink" }, { cidr: "203.0.113.0/25", name: "ylink" }, { cidr: "2001:db8::/64", name: "ylink" }], moreNetworks: 3 }),
  ]));
  await heading("4 VLANs");
  expect(screen.getByRole("columnheader", { name: "Network" })).toBeTruthy();
  expect(screen.getByRole("columnheader", { name: "Impact" })).toBeTruthy();
  const named = (id: string) => {
    const cell = within(screen.getByRole("table", { name: "VLANs" })).getByRole("rowheader", { name: id }).nextElementSibling!;
    return [...cell.children].map((line) => [...line.children].map((c) => (c.className === "vlans__networks" ? [...c.children].map((n) => n.textContent) : c.textContent)));
  };
  expect(named("10")).toEqual([["staff also clients"], ["No name", ["192.0.2.0/24"]]]);
  expect(named("30")).toEqual([["guests", ["10.30.0.0/16", "10.31.0.0/16"]]]);
  expect(named("99")).toEqual([["Old also older"]]);
  expect(named("4001")).toEqual([["xlink", ["198.51.100.16/29"]], ["ylink", ["203.0.113.0/25", "2001:db8::/64"]], ["zlink also far and 2 more", ["and 3 more"]]]);
  const field = screen.getByRole("searchbox", { name: "Find a VLAN" });
  for (const text of ["198.51.100.18", "198.51.100.16/29", "2001:db8::7", "xlink"]) {
    await user.clear(field);
    await user.type(field, text);
    await heading(`1 VLAN, with “${text}”`);
    expect(lines().map(([id]) => id)).toEqual(["4001"]);
  }
  await user.clear(field);
  await user.type(field, "198.51.100.99");
  await screen.findByRole("heading", { name: "No VLAN is like that" });
});

test("a site has its own, and its ports are those of the site", async () => {
  const user = userEvent.setup();
  const { location } = renderVlans("/ports/vlans?who=all");
  await heading("4 VLANs");
  await user.selectOptions(await screen.findByLabelText("Site"), "Warehouse");
  await heading("4 VLANs at Warehouse");
  expect(location()).toBe("/ports/vlans?who=all&site=site_warehouse");
  await user.click(screen.getByRole("link", { name: /ports with VLAN 30$/ }));
  // As many as were promised, on the other page.
  const total = (await createSamplePorts().ports({ siteId: "site_warehouse", vlan: 30 }, {})).total;
  await heading(`${total} ports at Warehouse, in VLAN 30`);
});

test("another site has no number until its own is there", async () => {
  const user = userEvent.setup();
  let answer = () => {};
  const slow = new Promise<void>((done) => (answer = done));
  renderVlans("/ports/vlans?who=all", { vlans: async (site) => (site ? slow.then(() => [some[0]!]) : some) });
  await heading("5 VLANs");
  await user.selectOptions(await screen.findByLabelText("Site"), "Warehouse");
  await heading("VLANs at Warehouse");
  expect(screen.queryByRole("group", { name: "VLANs by whether anybody is there" })).toBeNull();
  answer();
  await heading("1 VLAN at Warehouse");
});

test("the numbers of ports are those of the list, in the sample as on the server", { timeout: 40_000 }, async () => {
  const api = createSamplePorts({ full: true });
  for (const v of (await api.vlans("")).slice(0, 8)) expect([v.id, (await api.ports({ vlan: v.id }, { size: 1 })).total]).toEqual([v.id, v.untaggedPorts + v.taggedPorts]);
});

test("the two lists lead to each other", async () => {
  const user = userEvent.setup();
  const { location } = renderVlans("/ports/vlans?who=all");
  await heading("4 VLANs");
  const tabs = within(screen.getByRole("navigation", { name: "All switches" }));
  expect(tabs.getByRole("link", { name: "VLANs" }).getAttribute("aria-current")).toBe("page");
  await user.click(tabs.getByRole("link", { name: "Ports" }));
  await heading("76 ports");
  expect(location()).toBe("/ports");
  expect(within(screen.getByRole("navigation", { name: "All switches" })).getByRole("link", { name: "VLANs" }).getAttribute("aria-current")).toBeNull();
});

test("only so many lines come at once", async () => {
  const user = userEvent.setup();
  renderVlans("/ports/vlans", only(Array.from({ length: 450 }, (_, i) => vlan(i + 1))));
  await heading("450 VLANs");
  expect(lines()).toHaveLength(300);
  screen.getByRole("button", { name: "Show all 450" }).focus();
  await user.keyboard("{Enter}");
  expect(lines()).toHaveLength(450);
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "What if VLAN 301 is off?" }));
});

test("without any, and when the server refuses", async () => {
  renderVlans("/ports/vlans", {}, { empty: true });
  await screen.findByRole("heading", { name: "No switch has told of a VLAN yet" });
  expect(screen.getByRole("link", { name: "Set up your switches" })).toBeTruthy();
  cleanup();
  renderVlans("/ports/vlans", {}, { empty: true, role: "viewer" });
  await screen.findByRole("heading", { name: "No switch has told of a VLAN yet" });
  expect(screen.queryByRole("link", { name: "Set up your switches" })).toBeNull();
  cleanup();
  renderVlans("/ports/vlans?site=gone", {
    vlans: async () => {
      throw new ConnectError("there's no such site", Code.NotFound);
    },
  });
  await waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/no such site/i));
});

test("a Wi-Fi name finds its VLAN, separate from the switch name and the network", async () => {
  renderVlans("/ports/vlans?find=lobby", only([...some, vlan(44, { names: ["Visitors"], wifiNames: ["Lobby", "Patio"], moreWifiNames: 2 })]));
  await heading(/1 VLAN/);
  expect(lines().map((row) => row[0])).toEqual(["44"]);
  expect(screen.getByText("Lobby").closest(".vlans__wifi")!.textContent).toBe("Wi-Fi Lobby, Patio and 2 more");
});

test("a name that a switch gives stays text", async () => {
  renderVlans("/ports/vlans", only([vlan(5, { wifiNames: ["hotel\u202elive"], names: ["evil\u202egnp", "\u202eother"] })]));
  await heading("1 VLAN");
  expect(document.body.textContent).not.toContain("\u202e");
});

test("a VLAN is found by the switch name beside its network even when the names list omits it", async () => {
  const user = userEvent.setup();
  renderVlans("/ports/vlans", only([vlan(4001, {
    names: Array.from({ length: 20 }, (_, i) => `building-${i}`),
    moreNames: 1,
    networks: [{ cidr: "198.51.100.16/29", name: "West wing" }],
  })]));
  await heading("1 VLAN");
  expect(screen.getByText("West wing")).toBeTruthy();
  expect(lines()[0]![1]).not.toContain("and 1 more");
  await user.type(screen.getByRole("searchbox", { name: "Find a VLAN" }), "WEST");
  await heading("1 VLAN, with “WEST”");
  expect(lines().map(([id]) => id)).toEqual(["4001"]);
});

test("a name shared by two networks reduces the hidden count only once", async () => {
  renderVlans("/ports/vlans", only([vlan(4001, {
    names: Array.from({ length: 20 }, (_, i) => `building-${i}`),
    moreNames: 2,
    networks: [
      { cidr: "198.51.100.16/29", name: "West wing" },
      { cidr: "198.51.100.32/29", name: "West wing" },
    ],
  })]));
  await heading("1 VLAN");
  expect(lines()[0]![1]).toContain("and 1 more");
  expect(screen.getAllByText("West wing")).toHaveLength(1);
});
