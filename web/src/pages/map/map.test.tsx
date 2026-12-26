import { act, cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { fakeAuth, page, renderApp } from "../../test/render";
import { SearchApiProvider } from "../search/data/context";
import { createSampleApi } from "../search/data/sample";
import type { SearchApi } from "../search/data/types";
import { createSampleMap } from "./data/sample";
import { MapApiProvider } from "./data/source";
import type { MapApi, MapLink, MapNode, SiteMap } from "./data/types";
import MapPage from "./MapPage";
import { labelOf, portRanges, portWords, rootOf } from "./view";

interface Options {
  map?: Partial<MapApi>;
  search?: Partial<SearchApi>;
  auth?: ReturnType<typeof fakeAuth>;
}

function renderMap(at = "/map", { map = {}, search = {}, auth = fakeAuth({ signedIn: {} }) }: Options = {}) {
  const [api, found] = [{ ...createSampleMap(), ...map }, { ...createSampleApi(), ...search }];
  return renderApp([page("/map/:site?", () => <SearchApiProvider value={found}><MapApiProvider value={api}><MapPage /></MapApiProvider></SearchApiProvider>)], { at, auth });
}

const office = await createSampleMap().map("site_office");
/** The office's map with something else about it. */
const showing = (change: (map: SiteMap) => Partial<SiteMap>, more: Options = {}): Options => ({ ...more, map: { map: async () => ({ ...office, ...change(office) }) } });
const button = (name: RegExp) => screen.findByRole("button", { name });
const board = () => screen.findByRole("group", { name: /^sw-office, and what's connected/ });
const neighbor = (name: string) => button(new RegExp(`^${name}[A-Z\\d].*, (switch|router|access point|eye|unknown kind) on `));

test("starts with the site that has the most to show, and the switch with the most cables", async () => {
  const app = renderMap();
  await screen.findByRole("heading", { level: 1, name: "Office" });
  expect(app.location()).toBe("/map/site_office");
  expect(await screen.findByRole("heading", { level: 2, name: "sw-office" })).toBeTruthy();
  await screen.findByText(/of 48 ports in use/);
  // Each says in words what its line does.
  expect((await neighbor("ap-lobby")).textContent).toBe("ap-lobby13 behind it, access point on Gi1/0/24");
  expect((await neighbor("gw-office")).textContent).toBe("gw-officeRouter, router on lag1");
  const drawn = (await board()).querySelectorAll(".wire");
  expect([...drawn].map((g) => g.getAttribute("class")).toSorted()).toEqual([...Array(3).fill("wire wire--one"), "wire wire--both", "wire wire--both wire--blocked", "wire wire--guess", "wire wire--one wire--many"].toSorted());
  expect(screen.getByRole("list", { name: "What the lines mean" }).textContent).toBe("Only one end says soWorked out from where addresses are seenSeveral cables as oneBlocked by spanning treeNew or wrong, in that port");
});

describe("a cable", () => {
  test("says what it is, who says so, and what's at both ends", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    await user.click(await neighbor("sw-warehouse"));
    const said = within(screen.getByRole("region", { name: "The cable between sw-office and sw-warehouse" }));
    expect(said.getByText(/^10 Gbit/).parentElement!.textContent).toBe("10 Gbit/s. Both ends say so over LLDP.");
    // Each end that's read leads to what's on it, also at another site.
    expect(said.getByRole("link", { name: "Te1/1/1 of sw-office" }).getAttribute("href")).toBe("/?q=switch%3Asw-office+switch.port%3ATe1%2F1%2F1");
    expect(said.getByRole("link", { name: "Te1/1/2 of sw-warehouse" }).getAttribute("href")).toBe("/?q=switch%3Adev_sw_warehouse+switch.port%3ATe1%2F1%2F2");
    expect(said.getByRole("link", { name: "All of its ports" }).getAttribute("href")).toBe("/device/dev_sw_warehouse/network");
    expect(document.querySelectorAll(".wire--chosen")).toHaveLength(1);
    // The others step back until it's closed.
    expect(document.querySelectorAll(".wire--rest")).toHaveLength(6);
    await user.click(said.getByRole("button", { name: "Close" }));
    expect(document.querySelectorAll(".wire--rest, .wire--chosen")).toHaveLength(0);
  });

  test("of several that work as one has all of its ports", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    await user.click(await button(/^Gi1\/0\/43, leads to gw-office/));
    const said = screen.getByRole("region", { name: "The cable between sw-office and gw-office" });
    expect(said.textContent).toContain("2 cables that work as one. 1 Gbit/s each. Only one end says so over LLDP.");
    expect(said.textContent).toContain("lag1 (Gi1/0/43 and Gi1/0/44)");
    // Nobody reads the other end, so there's no search for it.
    expect(within(said).queryByRole("link", { name: /^eth1/ })).toBeNull();
  });

  test("that nobody announced says that it's worked out", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    await user.click(await neighbor("ap-west"));
    const said = screen.getByRole("region", { name: "The cable between sw-office and ap-west" });
    expect(said.textContent).toContain("Nobody says so. It's worked out from where addresses are seen, so something else can be in between.");
    expect(said.textContent).toContain("A port that isn't known");
    expect(said.textContent).toContain("Nobody reads it, so there can be more behind it.");
  });

  test("that's blocked by spanning tree is drawn with a break, named in the legend, and says so when chosen or pulled", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    const blocked = (await board()).querySelectorAll(".wire--blocked");
    expect(blocked).toHaveLength(1);
    expect(blocked[0]!.querySelectorAll(".wire__break")).toHaveLength(1);
    await user.click(await neighbor("sw-lab"));
    const said = screen.getByRole("region", { name: "The cable between sw-office and sw-lab" });
    expect(said.textContent).toContain("Blocked by spanning tree: a second way to sw-lab.");
    await user.click(within(said).getByRole("button", { name: /^What if I pull this/ }));
    const pulled = await screen.findByRole("region", { name: "If you pull the cable to sw-lab" });
    // It's the only cable to sw-lab on the map. So it isn't just a backup, whatever spanning tree said.
    expect(pulled.textContent).toContain("Panoptes can't say whether sw-lab would be cut off.");
    expect(pulled.textContent).toContain("Spanning tree blocks this link, as far as Panoptes knows.");
    expect(pulled.textContent).not.toMatch(/backup|nothing goes through it/);
    expect((await neighbor("sw-lab")).textContent).not.toContain("would be cut off");
  });

  test("that was blocked when a slow switch was last asked says when that was", async () => {
    const user = userEvent.setup();
    const stpReadAt = new Date(Date.now() - 40 * 60_000);
    renderMap("/map/site_office", showing(({ links }) => ({ links: links.map((l) => (l.stpState === "blocked" ? { ...l, stpReadAt } : l)) })));
    await user.click(await neighbor("sw-lab"));
    const said = screen.getByRole("region", { name: "The cable between sw-office and sw-lab" });
    expect(said.textContent).toContain("Blocked by spanning tree: a second way to sw-lab. That was read 40 minutes ago.");
  });

  test("that's gone is red at both ends, and says since when", async () => {
    const [first, ...others] = office.links;
    const at = new Date(Date.now() - 3 * 86_400_000);
    renderMap("/map/site_office", showing(() => ({ links: [{ ...first!, current: false, lastSeen: at }, ...others] })));
    expect((await button(/leads to sw-warehouse, which is gone$/)).className).toBe("socket socket--gone");
    expect((await neighbor("sw-warehouse")).parentElement!.textContent).toMatch(/, but not any moreGone since [A-Z][a-z]+ \d+$/);
    expect(document.querySelectorAll(".wire--old")).toHaveLength(1);
    // Something else can be in the port by now. That's solid, and the mark is on it.
    expect((await button(/leads to sw-warehouse, which is gone$/)).className).not.toContain("socket--bad");
    // Its name is over the port, because that's where somebody has to go.
    expect([...document.querySelectorAll(".board__name")].some((n) => n.textContent!.startsWith("Te1 sw-warehouse"))).toBe(true);
  });
});

test("whatever is chosen gets the view and the focus, each time, and gives the focus back", async () => {
  const user = userEvent.setup();
  const seen: Element[] = [];
  Element.prototype.scrollIntoView = function () { seen.push(this); };
  try {
    renderMap("/map/site_office");
    for (const name of ["sw-warehouse", "ap-lobby"]) {
      const from = await neighbor(name);
      await user.click(from);
      const details = screen.getByRole("region", { name: `The cable between sw-office and ${name}` });
      expect([document.activeElement, seen.at(-1)]).toEqual([details, details]);
      if (name === "ap-lobby") {
        await user.click(within(details).getByRole("button", { name: "Close" }));
        expect(document.activeElement).toBe(from);
      }
    }
  } finally {
    delete (Element.prototype as Partial<Element>).scrollIntoView;
  }
});

describe("on a phone, the list", () => {
  beforeEach(() => {
    // Everything is as wide as a phone.
    vi.stubGlobal("ResizeObserver", class {
      constructor(private tell: (entries: { contentRect: { width: number } }[]) => void) {}
      observe() { this.tell([{ contentRect: { width: 358 } }]); }
      disconnect() {}
    });
  });
  afterEach(() => vi.unstubAllGlobals());
  const rows = async () => (await screen.findAllByRole("button", { pressed: false })).flatMap((b) => (b.querySelector(".plate") ? [b.textContent!] : []));

  test("pulling the switch hollows the small face until it is put back", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    const used = () => document.querySelectorAll(".map__list .face__used").length;
    await waitFor(() => expect(used()).toBeGreaterThan(0));
    await user.click(await button(/^What if I pull this/));
    await waitFor(() => expect(used()).toBe(0));
    await user.click(await screen.findByRole("button", { name: "Put it back" }));
    expect(used()).toBeGreaterThan(0);
  });

  test("has each port once, with what it leads to first and whoever is behind that after it", async () => {
    renderMap("/map/site_office");
    await screen.findByText(/^Behind it/);
    const all = await rows();
    const ports = all.flatMap((r) => /^[^a-z]*(?:Te\d+)?/.exec(r)![0]);
    expect(new Set(ports).size).toBe(all.length);
    const [lobby, ...others] = all.filter((r) => r.includes("ap-lobby"));
    expect(others).toEqual([]);
    expect(lobby).toMatch(/^24ap-lobby.*Behind it: .*New in 24 hours$/);
  });

  test("says what's only worked out, and how many ports it leaves out", async () => {
    renderMap("/map/site_office");
    await screen.findByText(/^Behind it/);
    expect((await rows()).find((r) => r.includes("ap-west"))).toContain("Worked out");
    expect((await rows()).find((r) => r.includes("sw-lab"))).toContain("Blocked by spanning tree");
    expect((await rows()).find((r) => r.includes("sw-warehouse"))).not.toMatch(/Worked out|Only one end/);
    const more = await screen.findByRole("link", { name: /^\d+ more ports in use$/ });
    expect(more.getAttribute("href")).toBe("/device/dev_sw_office/network");
  });
});

describe("what's new or wrong", () => {
  const search = createSampleApi();
  test("isn't marked if the search doesn't answer or is off, and the map says so", async () => {
    renderMap("/map/site_office", { search: { search: () => Promise.reject(new Error("no")) } });
    expect(await screen.findByText("What's new or wrong isn't marked, because the search doesn't answer.")).toBeTruthy();
    cleanup();
    renderMap("/map/site_office", { auth: fakeAuth({ signedIn: { searchOff: true } }) });
    expect(await screen.findByText(/^What's new or wrong isn't marked, because it takes a search/)).toBeTruthy();
  });

  test("is being looked for until there's an answer, and from before if there's no newer one", { timeout: 60_000 }, async () => {
    // On a machine that's busy with other tests, too.
    const slow = { timeout: 15_000 };
    let answer = (): Promise<void> => Promise.resolve();
    let give = () => {};
    const gate = new Promise<void>((resolve) => (give = resolve));
    renderMap("/map/site_office", { search: { search: async (request, signal) => (await gate, await answer(), search.search(request, signal)) } });
    // A port without a mark looks fine, and nobody knows that yet.
    expect(await screen.findByText("Looking for what's new or wrong…", {}, slow)).toBeTruthy();
    give();
    await screen.findByRole("button", { name: /tank: Likely affected$/ }, slow);
    expect(screen.queryByText("Looking for what's new or wrong…")).toBeNull();
    answer = () => Promise.reject(new Error("no"));
    // Whoever comes back to the page after a minute gets it asked again.
    const later = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 60_000);
    window.dispatchEvent(new Event("visibilitychange"));
    expect(await screen.findByText(/^What's new or wrong is as of .*, because the search doesn't answer any more\.$/, {}, slow)).toBeTruthy();
    later.mockRestore();
    await screen.findByRole("button", { name: /tank: Likely affected$/ }, slow);
  });

  test("is looked for on every page of a busy switch, and it says if there are more than that", async () => {
    const pages: number[] = [];
    const busy = (lastPage: number, devices: number): Partial<SearchApi> => ({
      search: async (request) => {
        const found = await search.search({ ...request, page: 1 });
        if (request.query.includes("vuln")) return { ...found, hits: [] };
        pages.push(request.page);
        // The one with something wrong is on the last page.
        return { ...found, devices, lastPage, hits: request.page === Math.min(lastPage, 10) ? found.hits : [] };
      },
    });
    const [tank] = [/tank: Likely affected$/];
    renderMap("/map/site_office", { search: busy(3, 12) });
    await button(tank);
    expect(pages).toEqual([1, 2, 3]);
    cleanup();
    renderMap("/map/site_office", { search: busy(30, 3000) });
    await button(tank);
    expect(screen.getByText(/^What's new or wrong may be missing for 2,\d+ devices/)).toBeTruthy();
  });

  test("can be both from before and not all of it", { timeout: 60_000 }, async () => {
    const slow = { timeout: 15_000 };
    let down = false;
    const first: SearchApi["search"] = async (request) => {
      if (down) throw new Error("no");
      return { ...(await search.search({ ...request, page: 1 })), devices: 3000, lastPage: 1 };
    };
    renderMap("/map/site_office", { search: { search: first } });
    await screen.findByText(/^What's new or wrong may be missing for 2,\d+ devices/, {}, slow);
    down = true;
    const later = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 60_000);
    window.dispatchEvent(new Event("visibilitychange"));
    const both = await screen.findByText(/^What's new or wrong is as of/, {}, slow);
    later.mockRestore();
    expect(both.textContent).toMatch(/because the search doesn't answer any more\. What's new or wrong may be missing for 2,\d+ devices/);
  });
});

test("a switch that doesn't answer is drawn as it was, and counts what was in use", async () => {
  renderMap("/map/site_warehouse");
  const was = await screen.findByText(/were in use then/);
  expect(was.closest(".map__board")!.className).toContain("map__board--was");
});

test("a port of a stack says which switch it's on, wherever it isn't on it", async () => {
  expect(portWords("Gi2/0/24", false, true)).toBe("2/24");
  expect(portWords("Te1/1/1", true, true)).toBe("1/Te1");
  expect(portWords("Gi2/0/24", false, false)).toBe("24");
  expect(portWords("ge.24", false, true)).toBe("24"); // it doesn't say
});

test("the switch at the top leads to the most other switches, however many access points another one has", () => {
  const node = (id: string, kind: MapNode["kind"], polled = kind !== "access_point"): MapNode => ({ ...office.nodes.find((n) => n.polled)!, id, name: id, device: { id, name: id }, kind, polled, otherSite: undefined, devices: 5 });
  const link = (a: string, b: string, current = true): MapLink => ({ ...office.links[0]!, a: { ...office.links[0]!.a, node: a, port: b }, b: { ...office.links[0]!.b, node: b, port: a }, current });
  const map: SiteMap = {
    ...office,
    nodes: [node("full", "switch"), node("core", "switch"), node("east", "switch"), node("west", "router"), node("unread", "switch", false), ...[1, 2, 3, 4, 5].map((n) => node(`ap-${n}`, "access_point"))],
    links: [link("full", "core"), link("core", "east"), link("core", "west"), link("core", "unread"), ...[1, 2, 3, 4, 5].map((n) => link("full", `ap-${n}`))],
  };
  expect(rootOf(map, null)?.id).toBe("core");
  expect(rootOf(map, "full")?.id).toBe("full");
  // Several cables to one other switch count once, and those that are gone don't.
  const gone = { ...map, links: [...map.links.map((l) => (l.a.node === "core" ? { ...l, current: false } : l)), link("east", "west"), link("east", "west"), link("east", "west"), link("full", "east")] };
  expect(rootOf(gone, null)?.id).toBe("full");
  // Without other switches, the one with the most cables.
  expect(rootOf({ ...map, links: map.links.slice(4) }, null)?.id).toBe("full");
});

test("a port without a number has its name on it, and not half of it twice", () => {
  expect(labelOf("Management", true)).toBe("Mgmt");
  expect(labelOf("mgmt0", true)).toBe("Mgmt0");
  expect(labelOf("ManagementEthernet1/1", false)).toBe("Mgmt1");
  expect(labelOf("Console", true)).toBe("Conso");
  expect(labelOf("wan", false)).toBe("wan");
  expect(labelOf("Te1/1/4", true)).toBe("Te4");
  expect(labelOf("24", false)).toBe("24");
});

test("ports in a row are said as one range", () => {
  expect(portRanges(["1/24"])).toBe("1/24");
  expect(portRanges(["1/24", "1/25", "1/40"])).toBe("1/24, 1/25, and 1/40");
  expect(portRanges(["1/24", "1/25", "1/26", "2/27"])).toBe("1/24 to 1/26 and 2/27");
  expect(portRanges(["1", "3", "5", "7", "9", "11"])).toBe("1, 3, 5, 7 and others");
});

describe("a port", () => {
  test("with something wrong is red, with its number and the device's name above it", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    const socket = await button(/^Gi1\/0\/2, 1 device, tank: Likely affected$/);
    expect(socket.className).toContain("socket--bad");
    // On the same line as the names of lower ports, as long as they don't touch.
    expect([screen.getByText("2 tank"), screen.getByText("43 gw-office")].map((n) => [n.className, n.style.top])).toEqual([["board__name", "17px"], ["board__name", "17px"]]);
    await user.click(socket);
    const said = screen.getByRole("region", { name: "Port Gi1/0/2 of sw-office" });
    await waitFor(() => expect(said.textContent).toContain("tank: Likely affected"));
    expect(within(said).getByRole("link", { name: "tank" }).getAttribute("href")).toBe("/device/dev_02");
    expect(said.textContent).toContain("Up, at 1 Gbit/s. Labelled storage rack.");
    // Each VLAN has its own number of devices, and its own search.
    expect(said.textContent).toContain("VLAN 10 (1), 20 (1)");
    expect(within(said).getByRole("link", { name: "20 on Gi1/0/2" }).getAttribute("href")).toBe("/?q=switch%3Asw-office+switch.port%3AGi1%2F0%2F2+vlan%3A20");
    expect(within(said).getByRole("link", { name: "Search for what's on it" }).getAttribute("href")).toBe("/?q=switch%3Asw-office+switch.port%3AGi1%2F0%2F2");
  });

  test("they're one stop for the keyboard, and the arrow keys go through them", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    const ports = within(await screen.findByRole("group", { name: "The ports of sw-office" }));
    await ports.findByRole("button", { name: /tank: Likely affected/ });
    expect(ports.getAllByRole("button").filter((b) => b.tabIndex === 0)).toHaveLength(1);
    act(() => ports.getAllByRole("button")[0]!.focus());
    await user.keyboard("{ArrowRight}{Enter}");
    const third = document.activeElement;
    expect(third).toBe(screen.getByRole("region", { name: "Port Gi1/0/3 of sw-office" }));
    // Back to where that was chosen, to go on from there.
    await user.keyboard("{Escape}");
    expect(document.activeElement!.getAttribute("aria-label")).toMatch(/^Gi1\/0\/3/);
    await user.keyboard("{End}");
    expect(document.activeElement!.getAttribute("aria-label")).toMatch(/^Te1, Te1\/1\/1, leads to sw-warehouse/);
    await user.keyboard("{Home}{ArrowLeft}");
    expect(document.activeElement).toBe(ports.getAllByRole("button")[0]);
  });

  test("are those that the map knows of, if the switch's own list can't be read", async () => {
    renderMap("/map/site_office", { search: { switchPorts: () => Promise.reject(new Error("no")) } });
    expect(await button(/^Gi1\/0\/24, leads to ap-lobby$/)).toBeTruthy();
    expect(await neighbor("sw-warehouse")).toBeTruthy();
  });
});

describe("VLANs", () => {
  const vlan = (id: number, devices: number) => ({ id, name: "", devices, query: `vlan:${id}` });
  const root = office.nodes[0]!;

  test("one makes its ports stand out, and says where it is", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    await button(/tank: Likely affected/);
    await user.click(await button(/^20 storage$/));
    expect((await button(/tank: Likely affected/)).className).not.toContain("socket--dim");
    expect((await button(/^Gi1\/0\/3, 1 device/)).className).toContain("socket--dim");
    expect(screen.getByText(/in VLAN 20 now/).textContent).toBe("1 device is in VLAN 20 now: 1 on sw-office. A search for it also finds those that have left.");
    expect(screen.getByRole("link", { name: "A search for it" }).getAttribute("href")).toBe("/?q=site%3AOffice+vlan%3A20");
  });

  test("what isn't in it steps back, with its cable, and what is doesn't", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    // The access point at port 26 is in it, and so are most of what's behind the one at port 24. The eye isn't.
    await neighbor("ap-west");
    await user.click(await button(/^10 clients$/));
    const dims = async (name: string) => (await neighbor(name)).closest("li")!.className.includes("neighbor--dim");
    expect([await dims("ap-west"), await dims("ap-lobby"), await dims("eye-office"), await dims("sw-warehouse")]).toEqual([false, false, true, true]);
    // It says how many of this VLAN are there, and not how many devices in all.
    expect((await neighbor("ap-lobby")).textContent).toMatch(/^ap-lobby\d+ in VLAN 10, access point/);
    const rest = (await board()).querySelectorAll(".wire--rest");
    expect(rest).toHaveLength((await board()).querySelectorAll(".neighbor--dim").length);
    await user.click(await button(/^Every VLAN$/));
    expect((await board()).querySelectorAll(".wire--rest, .neighbor--dim")).toHaveLength(0);
  });

  test("a device on two ports counts once, because the switch counts and not the page", async () => {
    const user = userEvent.setup();
    // Two ports say one each, and it's the same device.
    const nodes = [{ ...root, vlans: [vlan(20, 1)], ports: root.ports.map((p, i) => ({ ...p, vlans: i < 2 ? [vlan(20, 1)] : [] })) }, ...office.nodes.slice(1)];
    renderMap("/map/site_office", showing(() => ({ nodes })));
    await user.click(await button(/^20 storage$/));
    expect(screen.getByText(/in VLAN 20 now/).textContent).toContain(": 1 on sw-office.");
  });

  test("a switch that has more VLANs than are listed says that it may have this one", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office", showing(() => ({ nodes: [{ ...root, vlans: [vlan(10, 5)], moreVlans: 3 }, ...office.nodes.slice(1)], moreVlans: 7 })));
    await user.click(await button(/^20 storage$/));
    expect(screen.getByText("sw-office has more VLANs than are listed here, so it may have this one too.")).toBeTruthy();
    expect(screen.getByText("This site has 7 more VLANs than can be chosen here.")).toBeTruthy();
    // It has the other one for sure.
    await user.click(await button(/^10 clients$/));
    expect(screen.queryByText(/may have this one too/)).toBeNull();
  });
});

describe("getting around", () => {
  test("a switch that's connected can be at the top instead, also at another site", async () => {
    const user = userEvent.setup();
    const app = renderMap("/map/site_office");
    await user.click(await neighbor("sw-warehouse"));
    await user.click(screen.getByRole("button", { name: "See its cables" }));
    await screen.findByRole("heading", { level: 2, name: "sw-warehouse" });
    expect(app.location()).toBe("/map/site_warehouse?switch=dev_sw_warehouse");
    expect(screen.getByText(/^Hasn't answered for \d+ (hours|days), so this is how things were$/)).toBeTruthy();
  });

  test("another site has its own map", async () => {
    const user = userEvent.setup();
    const app = renderMap("/map/site_office");
    await user.click(await button(/^Warehouse$/));
    await screen.findByRole("heading", { level: 1, name: "Warehouse" });
    expect(app.location()).toBe("/map/site_warehouse");
    await user.click(await button(/^Lab, where nothing is read$/));
    await screen.findByRole("heading", { name: "There's nothing to draw here" });
    expect(screen.getByRole("link", { name: "Add a network" }).getAttribute("href")).toBe("/settings/switches/find");
  });

  test("what isn't connected to the switch at the top is listed below", async () => {
    const user = userEvent.setup();
    const floor: MapNode = { ...office.nodes[0]!, id: "floor", name: "sw-floor", device: { id: "dev_floor", name: "sw-floor" }, devices: 9 };
    const alone: MapNode = { ...office.nodes[2]!, id: "alone", name: "ap-attic" };
    const app = renderMap("/map/site_office", showing((map) => ({ nodes: [...map.nodes, floor, alone] })));
    const rest = within(await screen.findByRole("region", { name: "The rest of this site" }));
    expect(rest.getByRole("list", { name: "Other cables" }).textContent).toMatch(/^sw-lab 3 to ap-west eth0Gone since/);
    // And not ap-west, which is on sw-lab, just above.
    expect(rest.getByText(/^Nobody knows/).textContent).toBe("Nobody knows what these are connected to: ap-attic");
    await user.click(within(screen.getByRole("region", { name: "Start from another switch" })).getByRole("button", { name: "sw-floor" }));
    await screen.findByRole("heading", { level: 2, name: "sw-floor" });
    expect(app.location()).toBe("/map/site_office?switch=dev_floor");
  });

  test("one that's read and doesn't say what's on it isn't empty: the port that leads there knows", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office", showing(({ nodes }) => ({ nodes: nodes.map((n) => (n.name === "ap-lobby" || n.name === "eye-office" ? { ...n, kind: "access_point" as const, polled: true, devices: 0, vlans: [], ports: [] } : n)) })));
    expect((await neighbor("ap-lobby")).textContent).toBe("ap-lobby13 behind it, access point on Gi1/0/24");
    expect((await neighbor("eye-office")).textContent).toBe("eye-officeAccess point, access point on Gi1/0/47");
    expect(within(screen.getByRole("region", { name: "Start from another switch" })).getAllByRole("listitem").map((l) => l.textContent!.trim())).toEqual(["ap-lobby", "eye-office"]);
    // The map has all of them already, so they aren't the rest of the site.
    expect(within(screen.getByRole("region", { name: "The rest of this site" })).queryByText("ap-lobby")).toBeNull();
    await user.click(await button(/^10 clients$/));
    expect((await neighbor("ap-lobby")).closest("li")!.className).not.toContain("neighbor--dim");
  });

  test("many of a kind are one box until somebody wants to see them", async () => {
    const user = userEvent.setup();
    const aps = Array.from({ length: 14 }, (_, i): MapNode => ({ ...office.nodes.find((n) => n.kind === "access_point")!, id: `ap${i}x`, name: `ap-${i}`, device: undefined }));
    const links = aps.map((ap, i): MapLink => ({ ...office.links[2]!, a: { ...office.links[2]!.a, port: `Gi1/0/${i + 27}` }, b: { ...office.links[2]!.b, node: ap.id } }));
    renderMap("/map/site_office", showing((map) => ({ nodes: [...map.nodes.filter((n) => n.kind !== "access_point"), ...aps], links: [...map.links.filter((l) => !l.b.node.startsWith("ap")), ...links] })));
    const together = await button(/^14 access points$/);
    // Without cables, it says where they are.
    expect(together.closest("li")!.textContent).toBe("14 access points on ports 27 to 40");
    expect(screen.queryByText("ap-3")).toBeNull();
    await user.click(together);
    expect(await neighbor("ap-3")).toBeTruthy();
    expect((await board()).querySelectorAll(".wire")).toHaveLength(4 + 14);
    await user.click(await button(/^Put the access points together again$/));
    expect(screen.queryByText("ap-3")).toBeNull();
  });
});

test("without a query there's no link, because an empty one finds everything", async () => {
  const user = userEvent.setup();
  const nodes = office.nodes.map((n) => ({ ...n, query: "", device: undefined, ports: n.ports.map((p) => ({ ...p, query: "", vlans: p.vlans.map((v) => ({ ...v, query: "" })) })) }));
  renderMap("/map/site_office", showing(() => ({ nodes, vlans: office.vlans.map((v) => ({ ...v, query: " " })) })));
  await user.click(await button(/^10 clients$/));
  await user.click(await button(/^Gi1\/0\/3, 1 device$/));
  expect(screen.getByRole("region", { name: "Port Gi1/0/3 of sw-office" }).textContent).toContain("1 device");
  expect(document.querySelectorAll('main a[href^="/?"]')).toHaveLength(0);
});

test("what machines call themselves is only text, and a map that's too large says so", async () => {
  const user = userEvent.setup();
  const evil = "<img src=x onerror=alert(1)>\u202e";
  renderMap("/map/site_office", showing((map) => ({ site: { id: "s", name: evil }, nodes: map.nodes.map((n) => ({ ...n, name: evil, description: evil })), moreNodes: 12, moreLinks: 1 })));
  await user.click(await button(/^<img.*, router on /));
  expect(document.querySelector("main img")).toBeNull();
  expect(document.body.innerHTML).not.toContain("\u202e");
  expect(screen.getByText(/12 machines and 1 link aren't on it/)).toBeTruthy();
});

test("without a switch, it leads administrators to adding one", async () => {
  renderMap("/map", { map: { sites: async () => [{ id: "s", name: "Office", polled: 0, devices: 0 }] } });
  await screen.findByRole("heading", { level: 1, name: "No switch is read yet" });
  expect(screen.getByRole("link", { name: "Add a network" }).getAttribute("href")).toBe("/settings/switches/find");
});

test("members are told whom to ask", async () => {
  renderMap("/map", { map: { sites: async () => [] }, auth: fakeAuth({ signedIn: { role: "member" } }) });
  await waitFor(() => expect(screen.getByText(/An administrator can add the first one/)).toBeTruthy());
  expect(screen.queryByRole("link", { name: "Add a network" })).toBeNull();
});

describe("what if I pull this", { timeout: 60_000 }, () => {
  const answer = (name: string) => screen.findByRole("region", { name: `If you pull ${name}` });

  test("says who'd be cut off by a cable, and what's behind it turns hollow", async () => {
    const user = userEvent.setup();
    const complaints = vi.spyOn(console, "error");
    renderMap("/map/site_office");
    await user.click(await neighbor("sw-warehouse"));
    await user.click(await button(/^What if I pull this/));
    const said = await answer("the cable to sw-warehouse");
    await waitFor(() => expect(said.textContent).toMatch(/^As far as Panoptes knows, at least \d+ devices would be cut off from gw-office\./));
    expect(document.activeElement).toBe(said);
    // There's one way back, in the bar that stays in sight.
    expect(await screen.findAllByRole("button", { name: "Put it back" })).toHaveLength(1);
    expect(said.textContent).toMatch(/sw-warehouse has stopped answering\. It was last read 2 hours ago/);
    expect(said.textContent).toContain("eye-warehouse would be cut off too, so nobody would hear what happens in 198.51.100.0/24.");
    expect((await neighbor("sw-warehouse")).getAttribute("class")).toContain("neighbor__button");
    expect((await neighbor("sw-warehouse")).textContent).toContain("would be cut off");
    expect((await neighbor("ap-lobby")).textContent).not.toContain("cut off");
    expect((await neighbor("gw-office")).parentElement!.textContent).toContain("Checked against this");
    // The numbers beside the switches are those of the list.
    const [, total] = /at least (\d+) devices/.exec(said.textContent!)!;
    const each = within(said).getAllByRole("group").map((g) => Number(/(\d+) devices?( through [\w-]+)?, on/.exec(g.textContent!)![1]));
    expect(each.reduce((a, b) => a + b, 0)).toBe(Number(total));

    // Escape goes back to where it was asked, and the map is whole again.
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("region", { name: /^If you pull/ })).toBeNull();
    expect(document.activeElement).toBe(await button(/^What if I pull this/));
    expect((await neighbor("sw-warehouse")).textContent).not.toContain("cut off");
    // The bar of the cable and the answer are about the same thing, and are two.
    expect(complaints).not.toHaveBeenCalled();
    complaints.mockRestore();
  });

  test("the whole group goes hollow when every access point is cut off", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office", { map: createSampleMap({ full: true }) });
    const group = await button(/^15 access points$/);
    await user.click(await button(/^What if I pull this/));
    await waitFor(() => expect(group.classList.contains("map__cut")).toBe(true));
    await user.keyboard("{Escape}");
    expect(group.classList.contains("map__cut")).toBe(false);
  });

  test("never hides what's really new or wrong, and doesn't look like it", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office");
    const wrong = async () => [...(await board()).querySelectorAll(".socket--bad, .socket--gone")].map((e) => `${e.className} ${e.textContent}`);
    await screen.findByText(/of 48 ports in use/);
    await waitFor(async () => expect((await wrong()).length).toBeGreaterThan(0));
    const before = await wrong();
    await user.click(await button(/^What if I pull this/));
    await within(await answer("sw-office")).findByText(/^As far as Panoptes knows/);
    expect(await wrong()).toEqual(before);
    // The eye is cut off with it, and it's a machine of its own.
    expect((await neighbor("eye-office")).textContent).toContain("would be cut off");
    expect((await board()).querySelectorAll("button.socket--free").length).toBeGreaterThan(5);
    // It says for as long as it lasts that this isn't so, and ends from anywhere.
    screen.getByText("If you pull sw-office");
    act(() => (document.activeElement as HTMLElement).blur());
    await user.keyboard("{Escape}");
    expect(screen.queryByText("If you pull sw-office")).toBeNull();
    expect((await board()).querySelectorAll("button.socket--free")).toHaveLength(0);
  });

  test("is asked anew for whatever is chosen next", async () => {
    const user = userEvent.setup();
    const asked = vi.fn(createSampleMap().pull);
    renderMap("/map/site_office", { map: { pull: asked } });
    await user.click(await button(/^What if I pull this/));
    await answer("sw-office");
    expect(asked.mock.calls[0]![0]).toEqual({ siteId: "site_office", node: "sw_office", port: undefined });
    await user.click(await neighbor("ap-lobby"));
    expect(screen.queryByRole("region", { name: /^If you pull/ })).toBeNull();
    expect(asked).toHaveBeenCalledTimes(1);
    await user.click(await button(/^What if I pull this/));
    const said = await answer("the cable to ap-lobby");
    await within(said).findByText(/^As far as Panoptes knows, 13 devices would be cut off from/);
    expect(asked.mock.calls[1]![0]).toMatchObject({ node: "sw_office", port: "Gi1/0/24", other: { node: "ap1", port: "eth0" } });
  });

  test("says what went wrong, and nothing about anybody", async () => {
    const user = userEvent.setup();
    renderMap("/map/site_office", { map: { pull: () => Promise.reject(new Error("no")) } });
    await user.click(await button(/^What if I pull this/));
    const said = await answer("sw-office");
    await within(said).findByRole("alert");
    expect(said.textContent).not.toContain("As far as");
    expect((await board()).textContent).not.toContain("would be cut off");
  });
});

test("the two ends of a stack keep their different unit numbers in a list", () => {
  expect(["1:53", "4:53"].map((name) => portWords(name, false, true))).toEqual(["1:53", "4:53"]);
});

test("a breakout uplink keeps both the socket and the channel", () => {
  expect(["qsfpplus1-1", "qsfpplus2-1"].map((name) => labelOf(name, true))).toEqual(["qs1-1", "qs2-1"]);
});
