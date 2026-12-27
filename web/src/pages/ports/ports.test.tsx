import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth, page, renderApp } from "../../test/render";
import { createSampleMap } from "../map/data/sample";
import { MapApiProvider } from "../map/data/source";
import "../search/testing"; // for what jsdom lacks
import { createSamplePorts } from "./data/sample";
import { PortsApiProvider } from "./data/source";
import type { ListedPort, PortChange, PortFilter, PortsApi } from "./data/types";
import PortsPage from "./PortsPage";

function renderPorts(at: string, overrides: Partial<PortsApi> = {}, { full = false, empty = false, role = "admin" as "admin" | "viewer" } = {}) {
  const api: PortsApi = { ...createSamplePorts({ full, empty }), ...overrides };
  const Provided = () => (
    <MapApiProvider value={createSampleMap({ full, empty })}>
      <PortsApiProvider value={api}>
        <PortsPage />
      </PortsApiProvider>
    </MapApiProvider>
  );
  return renderApp([page("/ports", Provided)], { at, auth: fakeAuth({ signedIn: { role } }) });
}

const heading = (name: RegExp | string) => screen.findByRole("heading", { level: 1, name });
const lines = () => within(screen.getByRole("table", { name: "Ports" })).getAllByRole("row").slice(1);
const lineOf = (port: string) => screen.getByRole("button", { name: `${port}, its history` }).closest("tr")!;
/** What's seen in its cells, by what's above them. */
const cells = (line: HTMLElement) => {
  const seen = line.cloneNode(true) as HTMLElement;
  for (const hidden of seen.querySelectorAll(".visually-hidden")) hidden.remove();
  return [...seen.children].map((c) => c.textContent!.trim());
};

const plain: ListedPort = {
  switch: { id: "d", name: "sw" }, site: { id: "s", name: "Office" }, name: "Gi1", alias: "", description: "", lag: "", state: "up", bitsPerSecond: 1e9, duplex: "full", untagged: [10], tagged: [], uplink: false, neighbors: [], query: "q", mismatches: [], devices: 0,
};
const only = (...ports: Partial<ListedPort>[]): Partial<PortsApi> => ({ ports: async () => ({ ports: ports.map((p) => ({ ...plain, ...p })), total: ports.length, states: { up: ports.length, down: 0, switched_off: 0 }, unsure: 0, fileLimit: 50_000 }) });

test("the first look has the counts, and what people ask for is one click away", async () => {
  const user = userEvent.setup();
  const { location } = renderPorts("/ports");
  await heading("76 ports");
  const states = () => within(screen.getByRole("group", { name: "Ports by state" })).getAllByRole("button").map((b) => b.textContent);
  expect(states()).toEqual(["40 up", "31 down", "5 switched off"]);
  expect(lines()).toHaveLength(76 + 2); // with the other end of one cable, below each of its two
  await user.click(await screen.findByRole("button", { name: /^\d+ free for 90 days$/ }));
  await heading(/^\d+ ports free for at least 90 days$/);
  expect(location()).toBe("/ports?free=90");
  // The numbers above stay what they are, and it's one of those that are down.
  expect(states()).toEqual(["40 up", "31 down", "5 switched off"]);
  await user.click(screen.getByRole("button", { name: "1 cable whose ends don't match" }));
  await heading("1 cable whose ends don't match");
  expect(location()).toBe("/ports?differ=any");
  await user.click(screen.getByRole("button", { name: "31 down" }));
  await heading("31 ports that are down");
  expect(location()).toBe("/ports?state=down");
  expect(screen.getByRole("button", { name: "31 down" }).getAttribute("aria-pressed")).toBe("true");
  // Once more, and it's all of them again.
  await user.click(screen.getByRole("button", { name: "31 down" }));
  await heading("76 ports");
  expect(location()).toBe("/ports");
});

test("a line has the port, how it is and since when, how it runs, and who's there or was", async () => {
  renderPorts("/ports?switch=dev_sw_office");
  await heading("50 ports on sw-office");
  expect(cells(lineOf("Gi1/0/2 of sw-office"))).toEqual(["sw-office", "2Gi1/0/2", "storage rack", expect.stringMatching(/^Up for /), "1 Gbit/s full", "10", "tank", ""]);
  expect(within(lineOf("Gi1/0/2 of sw-office")).getByRole("link", { name: "tank" }).getAttribute("href")).toMatch(/^\/device\/dev_/);
  // Somebody was on this one before it was plugged in elsewhere.
  expect(cells(lineOf("Gi1/0/40 of sw-office"))).toEqual(["sw-office", "40Gi1/0/40", "", "Down for 20 days", "", "10", "Last tank 20 days ago", ""]);
  // An access point has many behind it.
  const many = lineOf("Gi1/0/24 of sw-office");
  expect(cells(many)[6]).toMatch(/^ap-lobby and \d+ more$/);
  expect(within(many).getByRole("link", { name: /^\d+ more on Gi1\/0\/24$/ }).getAttribute("href")).toContain("switch.port");
});

test("the filters are in the address, and the file has the same ones", async () => {
  const user = userEvent.setup();
  const asked: PortFilter[] = [];
  const sample = createSamplePorts();
  const { location } = renderPorts("/ports?vlan=30&text=gi1", {
    ports: (filter, ...rest) => (asked.push(filter), sample.ports(filter, ...rest)),
    fileUrl: (filter) => `/file?${JSON.stringify(filter)}`,
  });
  await heading(/^\d+ ports, in VLAN 30, with “gi1”$/);
  expect(asked).toContainEqual({ vlan: 30, text: "gi1" });
  expect(decodeURI(screen.getByRole("link", { name: "Save as CSV" }).getAttribute("href")!)).toBe('/file?{"text":"gi1","vlan":30}');
  // With one of them chosen, they're open from the start.
  await user.selectOptions(await screen.findByLabelText("Site"), await screen.findByRole("option", { name: "Warehouse" }));
  await user.selectOptions(screen.getByLabelText("Switch"), await screen.findByRole("option", { name: "sw-warehouse" }));
  await user.selectOptions(screen.getByLabelText("Free for at least"), "180 days");
  await user.type(screen.getByLabelText("Neighbor"), "ap-");
  await waitFor(() => expect(new URLSearchParams(location().split("?")[1]).get("neighbor")).toBe("ap-"));
  expect(Object.fromEntries(new URLSearchParams(location().split("?")[1]))).toEqual({ vlan: "30", text: "gi1", site: "site_warehouse", switch: "dev_sw_warehouse", free: "180", neighbor: "ap-" });
  await user.click(screen.getByRole("button", { name: "Show every port" }));
  await heading("76 ports");
  expect(location()).toBe("/ports");
});

test("ports with errors are one click away, the worst first, with how many on the line", async () => {
  const user = userEvent.setup();
  const { location } = renderPorts("/ports");
  await user.click(await screen.findByRole("button", { name: "1 with errors since yesterday" }));
  await heading("1 port with errors since yesterday");
  expect(location()).toBe("/ports?errors=yes");
  const line = lineOf("Gi1/0/2 of sw-office");
  expect(cells(line)[3]).toBe("Up, 1,240 errors");
  expect(within(line).getByTitle("1,240 errors since yesterday, 1,100 from damaged frames")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Save as CSV" })).toBeTruthy();
  // It's one of several things to ask, and the others are asked instead of it.
  await user.click(screen.getByRole("button", { name: "31 down" }));
  await heading("31 ports that are down");
  expect(location()).toBe("/ports?state=down");
  cleanup();
  renderPorts("/ports?errors=yes&vlan=30", { ports: async () => ({ ports: [{ ...plain, errors: { count: 1, damaged: 1, hours: 3 } }], total: 1, states: { up: 1, down: 0, switched_off: 0 }, unsure: 0, fileLimit: 50_000 }) });
  await heading("1 port with errors since yesterday, in VLAN 30");
  expect(cells(lines()[0]!)[3]).toBe("Up, 1 error");
});

test("without a port that has errors, nothing says that there's none", async () => {
  renderPorts("/ports", { ports: async (filter) => ({ ...(await only(plain).ports!({}, {})), ...(filter.withErrors && { ports: [], total: 0 }) }) });
  await heading("1 port");
  await screen.findByRole("button", { name: /whose ends don't match$/ });
  expect(screen.queryByText(/errors/)).toBeNull();
  cleanup();
  // Whoever has come by a link sees what's asked for.
  renderPorts("/ports?errors=yes", { ports: async () => ({ ports: [], total: 0, states: { up: 0, down: 0, switched_off: 0 }, unsure: 0, fileLimit: 50_000 }) });
  await heading("0 ports with errors since yesterday");
  expect(screen.getByRole("button", { name: "0 with errors since yesterday" }).getAttribute("aria-pressed")).toBe("true");
});

test("a VLAN only counts once it is one", async () => {
  const user = userEvent.setup();
  const { location } = renderPorts("/ports");
  await heading("76 ports");
  await user.click(screen.getByRole("button", { name: "Filters" }));
  const field = screen.getByLabelText("VLAN");
  await user.type(field, "5000");
  expect(screen.getByText("A number from 1 to 4094")).toBeTruthy();
  await user.clear(field);
  await user.type(field, "30");
  await heading(/in VLAN 30$/);
  expect(location()).toBe("/ports?vlan=30");
  expect(screen.queryByText("A number from 1 to 4094")).toBeNull();
});

test("what hasn't been watched for long enough is counted, and not passed off as free or in use", async () => {
  const page = async (filter: PortFilter) => ({ ports: [], total: filter.freeDays ? 0 : 12, states: { up: 0, down: filter.freeDays ? 0 : 12, switched_off: 0 }, unsure: filter.freeDays ? 12 : 0, fileLimit: 50_000 });
  renderPorts("/ports", { ports: page });
  await screen.findByRole("button", { name: "0 free for 90 days" });
  expect(screen.getByText("12 not watched long enough")).toBeTruthy();
  cleanup();
  renderPorts("/ports?free=30", { ports: page });
  await screen.findByText(/^12 more are down and haven't been watched long enough to tell/);
  expect(screen.queryByText("12 not watched long enough")).toBeNull(); // once is enough
  await screen.findByRole("heading", { name: "No port is like that" });
});

test("while an answer is on its way, no number and no name of before stands beside the new question", async () => {
  const user = userEvent.setup();
  const sample = createSamplePorts();
  let answer = () => {};
  const slow = new Promise<void>((done) => (answer = done));
  const asked: PortFilter[] = [];
  renderPorts("/ports?switch=dev_sw_office", {
    ports: async (filter, ...rest) => {
      asked.push(filter);
      if (filter.freeDays === 365 || filter.switchId === "dev_sw_warehouse") await slow;
      return sample.ports(filter, ...rest);
    },
  });
  await heading("50 ports on sw-office");
  // The list has the counts by state, too. The other three are for what's one press away.
  expect(asked).toHaveLength(4);
  await user.selectOptions(await screen.findByLabelText("Free for at least"), "365 days");
  await heading("Ports on sw-office free for at least 365 days");
  expect(screen.getByRole("button", { name: "free for 365 days" })).toBeTruthy();
  expect(screen.getByRole("table", { name: "Ports" }).getAttribute("aria-busy")).toBe("true");
  await user.selectOptions(screen.getByLabelText("Free for at least"), "Free or not");
  await user.selectOptions(await screen.findByLabelText("Switch"), await screen.findByRole("option", { name: "Every switch" }));
  await heading("76 ports");
  await user.selectOptions(screen.getByLabelText("Site"), "Warehouse");
  await user.selectOptions(screen.getByLabelText("Switch"), await screen.findByRole("option", { name: "sw-warehouse" }));
  await heading("Ports on sw-warehouse");
  answer();
  await heading("26 ports on sw-warehouse");
});

test("a port that has moved to the next page meanwhile is there once", async () => {
  const user = userEvent.setup();
  const listed = (...names: string[]) => names.map((name) => ({ ...plain, name }));
  const page = { states: { up: 4, down: 0, switched_off: 0 }, unsure: 0, fileLimit: 3, total: 4 };
  renderPorts("/ports", { ports: async (_, { cursor }) => (cursor ? { ...page, ports: listed("Gi2", "Gi3") } : { ...page, ports: listed("Gi1", "Gi2"), next: "2" }) });
  await heading("4 ports");
  // The file has fewer than that.
  expect(screen.getByText("the first 3")).toBeTruthy();
  screen.getByRole("button", { name: "Show more, 2 are left" }).focus();
  await user.keyboard(" ");
  await waitFor(() => expect(lines().map((line) => cells(line)[1])).toEqual(["1Gi1", "2Gi2", "3Gi3"]));
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Gi3 of sw, its history" }));
});

test("loading more ports leaves the focus where someone moved it", async () => {
  const user = userEvent.setup();
  const pending = Promise.withResolvers<void>();
  const page = { states: { up: 2, down: 0, switched_off: 0 }, unsure: 0, fileLimit: 3, total: 2 };
  renderPorts("/ports", {
    ports: async (_, { cursor }) => {
      if (cursor) await pending.promise;
      return cursor ? { ...page, ports: [{ ...plain, name: "Gi2" }] } : { ...page, ports: [plain], next: "1" };
    },
  });
  (await screen.findByRole("button", { name: "Show more, 1 is left" })).focus();
  await user.keyboard("{Enter}");
  await screen.findByText("Loading…");
  const earlier = screen.getByRole("button", { name: "Gi1 of sw, its history" });
  earlier.focus();
  pending.resolve();
  await screen.findByRole("button", { name: "Gi2 of sw, its history" });
  expect(document.activeElement).toBe(earlier);
});

test("a port that's free on its switch's word says so", async () => {
  const ago = (days: number) => new Date(Date.now() - days * 86_400_000);
  const down = { state: "down" as const, since: { after: ago(200), by: ago(200) } };
  renderPorts("/ports?free=90", only({ ...down, watchedSince: ago(20) }, { ...down, name: "Gi2", watchedSince: ago(120) }));
  await heading(/free for at least 90 days$/);
  expect(lines().map((line) => cells(line)[3])).toEqual(["Down for 6 months", "Down for 6 months"]);
  expect(lines().map((line) => line.querySelector(".portlist__state")!.getAttribute("title")!.endsWith(", says the switch"))).toEqual([true, false]);
});

test("a switch that has gone quiet says how its ports were, and nothing about now", async () => {
  const user = userEvent.setup();
  const asOf = new Date(2020, 11, 3, 9, 30);
  const tank = { device: { id: "h", name: "tank" }, mac: "00:00:5e:00:53:04", from: new Date(2020, 9, 1), lastSeen: asOf, current: true };
  const since = { after: new Date(2020, 7, 1), by: new Date(2020, 7, 1) };
  renderPorts("/ports", { ...only({ state: "down", since, asOf }, { name: "Gi2", asOf, since, lastHost: tank, devices: 3 }), hosts: async () => ({ hosts: [tank] }), changes: async () => ({ changes: [], leftOut: 0 }) });
  await heading("2 ports");
  const [down, up] = lines();
  expect(cells(down!)[3]).toBe("Down, as of December 3, 2020");
  expect(cells(up!)[3]).toBe("Up, as of December 3, 2020");
  // Whoever was there then isn't there now, as far as anybody knows.
  expect(cells(up!)[6]).toMatch(/^Last tank \d+ years ago$/);
  await user.click(screen.getByRole("button", { name: "Gi2 of sw, its history" }));
  const story = await screen.findByRole("group", { name: "Gi2 of sw" });
  expect(await within(story).findByText("October 1, 2020 to December 3, 2020")).toBeTruthy();
  expect(within(story).queryByText(/^Since/)).toBeNull();
});

test("a site has its name also if none of its ports fits", async () => {
  renderPorts("/ports?site=site_warehouse&text=nobody");
  await heading("0 ports at Warehouse, with “nobody”");
});

test("a port of a quiet switch isn't free, in the sample as on the server", async () => {
  const api = createSamplePorts({ full: true });
  const at = async (filter: PortFilter) => api.ports({ switchId: "dev_sw_site_eastmere_9", ...filter }, { size: 500 });
  const down = await at({ state: "down" });
  expect(down.total).toBeGreaterThan(0);
  expect(down.ports.every((p) => p.asOf)).toBe(true);
  const free = await at({ freeDays: 30 });
  expect([free.total, free.unsure > 0]).toEqual([0, true]);
});

test("in the sample, nobody is on a port while it's down", { timeout: 40_000 }, async () => {
  for (const full of [false, true]) {
    const api = createSamplePorts({ full });
    const { ports } = await api.ports({}, { size: 10_000 });
    const wrong: string[] = [];
    let told = 0;
    for (const { switch: of, name, state, since } of ports) {
      const at = { switchId: of.id, port: name };
      const { hosts } = await api.hosts(at);
      const changes: PortChange[] = [];
      for (let next: string | undefined = "0"; next; ) {
        const page = await api.changes(at, next);
        changes.push(...page.changes);
        next = page.next;
      }
      if (hosts.length > 1 && changes.length > 1) told++;
      if (changes.length > 0 && (changes[0]!.since.by.getTime() !== since!.by.getTime() || changes[0]!.what !== state)) wrong.push(`${of.name} ${name} doesn't end as it is now`);
      // When it surely wasn't up: just before it came up, and from any other change until then.
      const down = changes.flatMap(({ what, since }, i): [number, number][] => {
        if (what === "up") return since.after ? [[since.after.getTime(), since.after.getTime()]] : [];
        const newer = changes[i - 1];
        return [[since.by.getTime(), newer ? (newer.since.after ?? newer.since.by).getTime() : Infinity]];
      });
      for (const { from, lastSeen } of hosts) {
        if (down.some(([start, end]) => from.getTime() < end && lastSeen.getTime() > start)) wrong.push(`${of.name} ${name}: ${from.toISOString()} to ${lastSeen.toISOString()}`);
      }
    }
    expect(wrong.length, wrong.slice(0, 5).join("\n")).toBe(0);
    expect(told).toBeGreaterThan(20);
  }
});

test("what's plugged in itself comes before who's behind it, unless it's only how things were", async () => {
  const lastHost = { device: { id: "p", name: "phone" }, mac: "00:00:5e:00:53:04", from: new Date(), lastSeen: new Date(), current: true };
  const hall = { pluggedIn: { device: { id: "ap", name: "ap-hall" }, read: true, behind: 8 }, neighbors: [{ name: "Hall", mac: "", port: "eth0", device: { id: "ap", name: "ap-hall" } }], lastHost, devices: 8 };
  renderPorts("/ports", only(hall, { name: "Gi2", ...hall, asOf: new Date(Date.now() - 3 * 86_400_000) }, { name: "Gi3", pluggedIn: { device: { id: "", name: "sw-attic" }, read: false, behind: 0 } }));
  await heading("3 ports");
  // The neighbor's name isn't there twice.
  expect(lines().map((line) => cells(line).slice(6))).toEqual([["ap-hall and 8 more", "Port eth0"], ["Last phone just now", "ap-hall eth0"], ["sw-attic", ""]]);
  expect(within(lines()[0]!).getAllByRole("link", { name: "ap-hall" })[0]!.getAttribute("href")).toBe("/device/ap/network");
});

test("a neighbor is called what its own page is called, and what it announces only if nobody knows it", async () => {
  renderPorts("/ports", only({ neighbors: [{ name: "Hall AP", mac: "", port: "", device: { id: "ap", name: "ap-hall" } }] }, { name: "Gi2", neighbors: [{ name: "Yard AP", mac: "", port: "" }] }));
  await heading("2 ports");
  expect(lines().map((l) => /ap-hall|Hall AP|Yard AP/.exec(l.textContent!)?.[0])).toEqual(["ap-hall", "Yard AP"]);
});

test("two ends that don't match are below each other, with what's different", async () => {
  const end = { at: { device: { id: "e", name: "far" }, port: "24" }, bitsPerSecond: 1e8, duplex: "full" as const, untagged: [10], tagged: [] };
  const wrong = { tagged: [20], otherEnd: end, mismatches: ["vlan" as const, "speed" as const], neighbors: [{ name: "far", mac: "", port: "24", device: { id: "e", name: "far" } }] };
  renderPorts("/ports", only(wrong));
  await heading("1 port");
  const [near, far] = lines();
  expect(cells(near!)).toEqual(["sw", "1Gi1", "", "Up", "1 Gbit/s full", "10, tagged 20", "", ""]);
  expect(cells(far!)).toEqual(["far", "24", "", "The other end", "100 Mbit/s full", "10", "VLANs and speeds differ 20 only on sw"]);
  expect(within(far!).getByText("VLANs and speeds differ").className).toBe("flag");
  cleanup();
  // Where all of them are wrong, none is red.
  renderPorts("/ports?differ=any", only({ ...wrong, otherEnd: { ...end, asOf: new Date(Date.now() - 5 * 86_400_000) } }));
  await heading("1 cable whose ends don't match");
  expect(screen.getByText("VLANs and speeds differ").className).not.toBe("flag");
  expect(cells(lines()[0]!)[3]).toBe("Up");
  expect(cells(lines()[1]!)[3]).toMatch(/^The other end, as of /);
});

test("a cable is there once, by the end that's asked for", async () => {
  const api = createSamplePorts({ full: true });
  const ends = async (filter: PortFilter) => (await api.ports({ mismatches: ["vlan", "speed", "duplex"], ...filter }, { size: 500 })).ports.map((p) => `${p.switch.name} ${p.name}`);
  const all = await ends({});
  const { ports } = await api.ports({ mismatches: ["vlan", "speed", "duplex"] }, { size: 500 });
  expect(ports.filter((p) => all.includes(`${p.otherEnd!.at.device.name} ${p.otherEnd!.at.port}`))).toEqual([]);
  expect(all).toContain("sw-office Te1/1/1");
  expect(await ends({ switchId: "dev_sw_warehouse" })).toEqual(["sw-warehouse Te1/1/2"]);
});

test("ports go by the switch's own names, and long names of switches keep their end", { timeout: 40_000 }, async () => {
  renderPorts("/ports?site=site_birchwater", {}, { full: true });
  await heading("432 ports at Birchwater");
  const line = lineOf("2:14 of birchwater-library-2nd-01");
  expect(cells(line)[1]).toBe("142:14");
  const link = within(line).getByRole("link", { name: "birchwater-library-2nd-01" });
  expect([...link.firstElementChild!.children].map((c) => c.textContent)).toEqual(["birchwater-library-2nd", "-01"]);
});

test("a port keeps its numbers, however long its name is", async () => {
  renderPorts("/ports", only(...["TwentyFiveGigE1/0/14", "Eth1/49/2", "qsfpplus1-2", "2:14", "7", "mgmt"].map((name) => ({ name }))));
  await heading("6 ports");
  const parts = lines().map((line) => [...line.querySelector(".portlist__name .portlist__called")!.children].map((c) => c.textContent));
  expect(parts).toEqual([["TwentyFiveGigE", "1/0/14"], ["Eth", "1/49/2"], ["qsfpplus", "1-2"], ["2:14"], ["7"], ["mgmt"]]);
});

test("a switch's name is loud where its ports begin, also before it's in the inventory", async () => {
  const at = (name: string, port: string) => ({ switch: { id: "", name }, name: port });
  renderPorts("/ports", only(at("sw-a", "1"), at("sw-a", "2"), at("sw-b.example.com", "1")));
  await heading("3 ports");
  expect(lines().map((line) => line.className.includes("--first"))).toEqual([true, false, true]);
  // The end of a domain tells nothing apart.
  expect(lines()[2]!.querySelector(".portlist__start")!.textContent).toBe("sw-b.example.com");
});

test("a line opens to who was there and when it went up and down, and only asks for that then", async () => {
  const user = userEvent.setup();
  const sample = createSamplePorts();
  const [hosts, changes] = [vi.fn(sample.hosts), vi.fn(sample.changes)];
  const { location } = renderPorts("/ports", { hosts, changes });
  await heading("76 ports");
  expect(hosts).not.toHaveBeenCalled();
  const button = screen.getByRole("button", { name: "Gi1/0/2 of sw-office, its history" });
  await user.click(button);
  const story = await screen.findByRole("group", { name: "Gi1/0/2 of sw-office" });
  expect(await within(story).findByRole("link", { name: "tank" })).toBeTruthy();
  expect(story.querySelector("p")!.textContent).toBe("At Office. 1,240 errors since yesterday, 1,100 from damaged frames.");
  expect((await within(story).findAllByText(/^(Came up|Went down)$/)).length).toBeGreaterThan(1);
  expect(hosts.mock.calls.map(([at]) => at)).toEqual([{ switchId: "dev_sw_office", port: "Gi1/0/2" }]);
  expect(within(story).getByRole("link", { name: "Search for what's on it" }).getAttribute("href")).toContain("switch.port");
  await user.click(within(story).getByRole("button", { name: "Only this switch" }));
  await heading("50 ports on sw-office");
  expect(location()).toBe("/ports?switch=dev_sw_office");
  // Anywhere on the line does it too, and a link doesn't.
  await user.click(within(lineOf("Gi1/0/2 of sw-office")).getByText("storage rack"));
  expect(screen.queryByRole("group", { name: "Gi1/0/2 of sw-office" })).toBeNull();
});

test("a history that's too long goes on, and says what wasn't kept", async () => {
  const user = userEvent.setup();
  const by = (n: number) => new Date(Date.UTC(2026, 0, 1, 0, n));
  const changes = vi.fn(async (_: unknown, cursor?: string) => ({ changes: [{ what: "down" as const, since: { after: by(1), by: by(cursor ? 2 : 3) } }], next: cursor ? undefined : "100", leftOut: 340 }));
  renderPorts("/ports", { ...only({}), changes, hosts: async () => ({ hosts: [] }) });
  await user.click(await screen.findByRole("button", { name: "Gi1 of sw, its history" }));
  await screen.findByText("340 more changes weren't kept.");
  expect(screen.getByText("Nobody, as far as Panoptes knows.")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Show earlier ones" }));
  await waitFor(() => expect(screen.getAllByText("Went down")).toHaveLength(2));
  expect(changes.mock.calls.map(([, cursor]) => cursor)).toEqual([undefined, "100"]);
});

test("thousands of ports come a page at a time", { timeout: 40_000 }, async () => {
  const user = userEvent.setup();
  const sample = createSamplePorts({ full: true });
  const cursors: (string | undefined)[] = [];
  renderPorts("/ports", { ports: (filter, page, signal) => (page.size || cursors.push(page.cursor), sample.ports(filter, page, signal)) }, { full: true });
  await heading("6,172 ports");
  const before = lines().length;
  expect(before).toBeLessThan(110);
  await user.click(screen.getByRole("button", { name: "Show more, 6,072 are left" }));
  await screen.findByRole("button", { name: "Show more, 5,972 are left" });
  expect(cursors).toEqual([undefined, "100"]);
  expect(lines().length).toBeGreaterThan(before + 90);
});

test("without a switch, it says how to get one, to whoever can", async () => {
  renderPorts("/ports", {}, { empty: true });
  await screen.findByRole("heading", { name: "No switch has been read yet" });
  expect(screen.getByRole("link", { name: "Set up your switches" }).getAttribute("href")).toBe("/settings/switches");
  expect(screen.queryByRole("button", { name: /free for/ })).toBeNull();
  cleanup();
  renderPorts("/ports", {}, { empty: true, role: "viewer" });
  await screen.findByRole("heading", { name: "No switch has been read yet" });
  expect(screen.queryByRole("link", { name: "Set up your switches" })).toBeNull();
});

test("says what the server says, such as about a switch that isn't there any more", async () => {
  const fail = async () => {
    throw new ConnectError("this device isn't a switch that's polled", Code.NotFound);
  };
  renderPorts("/ports?switch=gone", { ports: fail });
  expect((await screen.findByRole("alert")).textContent).toMatch(/isn't a switch/);
  expect(screen.getByRole("button", { name: "Show every port" })).toBeTruthy();
});

test("names from the network stay text, and a switch that isn't in the inventory has no links", async () => {
  const evil = "evil\u202egnp";
  renderPorts("/ports?neighbor=x", only({ switch: { id: "", name: evil }, name: `${evil}7`, alias: evil, neighbors: [{ name: evil, mac: "", port: evil }], lastHost: { device: { id: "", name: "" }, mac: "00:00:5e:00:53:04", from: new Date(), lastSeen: new Date(), current: true } }));
  await heading(/^1 port, next to “x”$/);
  expect(document.body.textContent).not.toContain("\u202e");
  expect(screen.queryByRole("button", { name: /its history/ })).toBeNull();
  const [line] = lines();
  expect(within(line!).queryAllByRole("link")).toEqual([]);
  expect(line!.textContent).toContain("00:00:5e:00:53:04");
});
