import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { fakeAuth, page, renderApp } from "../../test/render";
import { createSamplePorts } from "../ports/data/sample";
import { PortsApiProvider } from "../ports/data/source";
import VlansPage from "../ports/vlans/VlansPage";
import { SearchApiProvider } from "../search/data/context";
import type { SwitchPorts } from "../search/data/network";
import { createSampleApi } from "../search/data/sample";
import type { SearchApi } from "../search/data/types";
import DevicePage from "../search/device/DevicePage";
import "../search/testing"; // for what jsdom lacks
import { createSampleMap } from "./data/sample";
import { MapApiProvider } from "./data/source";
import type { Pick, Pulled } from "./data/types";
import MapPage from "./MapPage";
import { noOff, nothing, states } from "./vlanOff.states";

/** The pages where a VLAN can be asked about, with the server's answer and what it was asked. */
function show(at: string, answer?: Pulled | ((pick: Pick) => Pulled), search: Partial<SearchApi> = {}) {
  const asked: Pick[] = [];
  const sample = createSampleMap();
  const map = { ...sample, pull: async (pick: Pick) => (asked.push(pick), answer === undefined ? sample.pull(pick) : typeof answer === "function" ? answer(pick) : answer) };
  const provide = (Page: React.ComponentType) => () => (
    <SearchApiProvider value={{ ...createSampleApi(), ...search }}>
      <MapApiProvider value={map}>
        <PortsApiProvider value={createSamplePorts()}>
          <Page />
        </PortsApiProvider>
      </MapApiProvider>
    </SearchApiProvider>
  );
  return { ...renderApp([page("/ports/vlans", provide(VlansPage)), page("/map/:site?", provide(MapPage)), page("/device/:id/:tab?", provide(DevicePage))], { at, auth: fakeAuth({ signedIn: {} }) }), asked };
}

const answer = (name: string) => screen.findByRole("region", { name });
const says = (region: HTMLElement) => region.querySelector(".pulled__says")!.textContent;

test("a VLAN is asked about with one press, its answer has an address, and closing it leads back to where that was", async () => {
  const user = userEvent.setup();
  const { location, asked } = show("/ports/vlans?site=site_office", states.server);
  const ask = await screen.findByRole("button", { name: "What if VLAN 10 is off?" });
  expect(ask.textContent).toBe("What if VLAN 10 is off?");
  await user.click(ask);
  const region = await answer("If VLAN 10 were off");
  await waitFor(() => expect(says(region)).toBe("dc-01, dhcp-1 and 35 other devices would be cut off, and 12 would lose VLAN 20"));
  expect(location()).toBe("/ports/vlans?site=site_office&off=10");
  expect(asked).toEqual([{ siteId: "site_office", node: "", vlan: 10 }]);
  expect(screen.queryByRole("table", { name: "VLANs" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Close" }));
  expect(location()).toBe("/ports/vlans?site=site_office");
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("button", { name: "What if VLAN 10 is off?" })));
  await user.keyboard("{Enter}");
  await answer("If VLAN 10 were off");
  await user.keyboard("{Escape}");
  await screen.findByRole("table", { name: "VLANs" });
});

test("a server opens to who needs it, and everybody else is with their switch", async () => {
  const user = userEvent.setup();
  show("/ports/vlans?off=20", states.server);
  const table = await screen.findByRole("table", { name: "Loses VLAN 20" });
  expect(within(table).getAllByRole("columnheader").slice(0, 4).map((h) => h.textContent)).toEqual(["Loses VLAN 20", "Port", "What's on it", "In VLAN 20"]);
  // Two links for a port: who's on it, and its switch.
  expect(within(table).getByRole("link", { name: "1:7 of sw-server-01" }).getAttribute("href")).toMatch(/^\/\?q=switch/);
  await user.click(within(table).getByRole("button", { name: "dhcp-1" }));
  const networks = within(table).getByRole("table", { name: "Gives out addresses in 14 other networks" });
  expect(within(networks).getAllByRole("row")[1]!.textContent).toBe("10.30.0.0/22412 addresses given out");
  expect(within(table).getByText("And 10 more")).toBeTruthy();
  expect(within(table).getByRole("link", { name: "Go to dhcp-1" }).getAttribute("href")).toBe("/device/dev_dhcp-1");
  await user.click(within(table).getByRole("button", { name: "sw-server-01" }));
  expect(within(table).getByRole("link", { name: "Search for them" })).toBeTruthy();
  expect(screen.getByText("Who else uses these isn't known.")).toBeTruthy();
  await user.click(screen.getByText("What isn't known"));
  expect(screen.getByText("Where dhcp-02 is isn't known.")).toBeTruthy();
});

test("another part of the same VLAN is a press away, and the way back stays where it was", async () => {
  const user = userEvent.setup();
  const [main, harbor] = [{ id: "m", name: "Main" }, { id: "h", name: "Harbor" }];
  const { asked } = show("/ports/vlans?off=20", (pick) =>
    "deviceId" in pick
      ? { ...nothing, devices: pick.deviceId === "dev_h" ? 14 : 30, off: pick.deviceId === "dev_h" ? { ...noOff, sites: [harbor], otherParts: [{ switch: { id: "dev_m", name: "sw-m" }, sites: [main], devices: 30 }] } : noOff }
      : { ...nothing, devices: 30, off: { ...noOff, sites: [main], otherParts: [{ switch: { id: "dev_h", name: "sw-h" }, sites: [harbor], devices: 14 }] } },
  );
  const region = await answer("If VLAN 20 were off");
  const parts = () => region.querySelector(".vlanoff__parts")!.textContent;
  await waitFor(() => expect(parts()).toBe("At MainAt Harbor, 14 devices"));
  await user.click(within(region).getByRole("button", { name: "At Harbor, 14 devices" }));
  await waitFor(() => expect(says(region)).toBe("14 devices would be cut off"));
  expect(parts()).toBe("At Main, 30 devicesAt Harbor");
  expect(asked.at(-1)).toEqual({ deviceId: "dev_h", vlan: 20 });
});

test("many machines are a few at first, and those that only may lose it say so", async () => {
  const user = userEvent.setup();
  show("/ports/vlans?off=99", { ...states.management, groups: [{ ...states.server.groups[2]!, may: true }], off: { ...states.management.off, mayLose: 4 } });
  const table = await screen.findByRole("table", { name: "Loses VLAN 99" });
  await user.click(within(table).getByRole("button", { name: /^38 switches/ }));
  const switches = within(table).getByRole("table", { name: "38 switches" });
  expect(within(switches).getAllByRole("row")).toHaveLength(11);
  await user.click(within(table).getByRole("button", { name: "Show 28 more" }));
  expect(within(switches).getAllByRole("row")).toHaveLength(39);
  expect(within(table).getByRole("button", { name: "sw-south-01 May lose VLAN 99" })).toBeTruthy();
  expect(screen.getAllByRole("table", { name: /^Loses|^May/ })).toHaveLength(1);
});

test("two parts are two tables", async () => {
  const [a, b] = states.server.groups;
  show("/ports/vlans?off=50", { ...nothing, groups: [{ ...a!, part: 2 }, { ...b!, part: 1 }], off: { ...noOff, vlan: 50, twoParts: true } });
  await waitFor(() => expect(screen.getByText("VLAN 50 would be in two parts")).toBeTruthy());
  const rows = (name: string) => within(screen.getByRole("table", { name })).getAllByRole("button").map((r) => r.textContent);
  expect([rows("In one part"), rows("In the other part")]).toEqual([["sw-server-02"], ["sw-server-01"]]);
});

const port = (user: ReturnType<typeof userEvent.setup>) => async (name: RegExp) => user.click(await screen.findByRole("button", { name }));

test("on the map, a cable's VLANs are words to press, and the cable goes with the question", async () => {
  const user = userEvent.setup();
  const { asked } = show("/map/site_office", states.trunk);
  await port(user)(/^sw-warehouse[A-Z\d].*, switch on /);
  const strip = await screen.findByRole("region", { name: "The cable between sw-office and sw-warehouse" });
  const choice = await within(strip).findByRole("group", { name: "What if one VLAN is off here?" });
  const [first] = within(choice).getAllByRole("button");
  const name = first!.getAttribute("aria-label")!;
  expect(name).toContain(first!.textContent);
  await user.click(first!);
  const vlan = Number(/\d+/.exec(name)![0]);
  const region = await answer(`If VLAN ${vlan} were off on the cable to sw-warehouse`);
  await waitFor(() => expect(says(region)).toBe("9 devices would be cut off, and 2 would lose VLAN 20"));
  expect(asked).toEqual([{ siteId: "site_office", node: "sw_office", port: "Te1/1/1", other: { node: "sw_warehouse", port: "Te1/1/2" }, vlan }]);
  // One "Close" in sight, and nothing else to ask meanwhile.
  expect(screen.getAllByRole("button", { name: "Close" })).toHaveLength(1);
  expect(within(strip).queryByRole("button", { name: /^What if/ })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Close" }));
  await waitFor(() => expect(document.activeElement).toBe(within(strip).getByRole("button", { name })));
  expect(within(strip).getByRole("button", { name: "What if I pull this?" })).toBeTruthy();
});

test("a map that's about one VLAN only asks about that one", async () => {
  const user = userEvent.setup();
  show("/map/site_office?vlan=10");
  await port(user)(/^sw-warehouse[A-Z\d].*, switch on /);
  const strip = await screen.findByRole("region", { name: "The cable between sw-office and sw-warehouse" });
  const all = () => within(strip).getAllByRole("button", { name: /VLAN/ }).map((b) => b.textContent);
  await waitFor(() => expect(all()).toEqual(["What if VLAN 10 is off here?"]));
});

test("of many VLANs on a port, one is found by its number or a word", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  const many = async (id: string): Promise<SwitchPorts> => {
    const data = await sample.switchPorts(id);
    return { ...data, vlans: [...Array(150).keys()].map((i) => ({ id: 1000 + i, name: i === 7 ? "Lab" : `floor-${i}`, addresses: [] })), ports: data.ports.map((p) => (p.name === "Gi1/0/2" ? { ...p, tagged: [...Array(150).keys()].map((i) => 1000 + i) } : p)) };
  };
  const { asked } = show("/device/dev_sw_office/network", states.trunk, { switchPorts: many });
  await port(user)(/^Gi1\/0\/2,/);
  const field = await screen.findByRole("combobox", { name: "What if one VLAN is off here?" });
  await user.type(field, "lab");
  expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual(["1007 Labnobody seen"]);
  await user.clear(field);
  await user.type(field, "1149{Enter}");
  await answer("If VLAN 1149 were off on port Gi1/0/2");
  expect(asked).toEqual([{ deviceId: "dev_sw_office", port: "Gi1/0/2", vlan: 1149 }]);
  await user.click(screen.getByRole("button", { name: "Close" }));
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("combobox", { name: "What if one VLAN is off here?" })));
});

test("a switch's own list of VLANs asks about all of one, and only one answer is open", async () => {
  const user = userEvent.setup();
  const { asked } = show("/device/dev_sw_office/network", states.link);
  await user.click(await screen.findByRole("button", { name: "What if VLAN 4001 is off?" }));
  const region = await answer("If VLAN 4001 were off");
  await waitFor(() => expect(says(region)).toBe("core-north and core-south would lose this link"));
  expect(asked).toEqual([{ deviceId: "dev_sw_office", vlan: 4001 }]);
  await user.click(screen.getByRole("button", { name: "What if I pull this?" }));
  await answer("If you pull sw-office");
  expect(screen.queryByRole("region", { name: "If VLAN 4001 were off" })).toBeNull();
});

test("the sample answers for itself, and nothing sounds as if it could be turned off here", async () => {
  for (const at of ["/ports/vlans?off=10", "/ports/vlans?off=50", "/ports/vlans?off=4001", "/ports/vlans?off=77"]) {
    show(at);
    await waitFor(() => expect(document.querySelector(".pulled__says")).toBeTruthy());
    expect(document.querySelector("main")!.textContent).not.toMatch(/turn off|shut|apply|confirm|unused|safe/i);
    expect(document.querySelectorAll(".pulled__head > p").length).toBeLessThanOrEqual(2);
    cleanup();
  }
});
