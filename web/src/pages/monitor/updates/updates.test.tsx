import { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../../search/data/sample";
import type { SearchApi } from "../../search/data/types";
import type { NetworkUpdate, UpdateDevices, UpdatePart } from "../../search/data/vulnerabilities";
import { renderMonitor } from "../testing";
import { whatIsThere, whatItHas, whatStays, whatToUpdate } from "./words";

const part = (product: string, version: string, more: Partial<UpdatePart> = {}): UpdatePart => ({ product, version, devices: 1, included: false, ...more });
const update = (more: Partial<NetworkUpdate> = {}): NetworkUpdate => ({
  id: "u", kind: "software", name: "nginx", atLeast: "1.29.4", later: false, devices: 1, probably: 0, vulnerabilities: 3, critical: 0, high: 0, exploited: 0, open: 0, openExploited: 0, parts: [part("nginx", "1.24.0")], ...more,
});
const firmware = (more: Partial<NetworkUpdate> = {}) => update({ kind: "firmware", name: "", atLeast: undefined, maker: "Northgate Networks", type: "WAP", ...more });
const system = (more: Partial<NetworkUpdate> = {}) => update({ kind: "system", name: "Northgate Edge", atLeast: "6.8.0", parts: [part("Northgate Edge", "6.7.1", { devices: 2 }), part("OpenSSH", "8.1", { included: true })], ...more });

const show = (updates: NetworkUpdate[] | Error, more: Partial<SearchApi> = {}) =>
  renderMonitor("/monitor/updates", { auth: fakeAuth({ signedIn: { role: "viewer" } }), search: { ...createSampleApi(), updates: async () => { if (updates instanceof Error) throw updates; return updates; }, ...more } });
const table = () => screen.findByRole("table", { name: "Updates" });
const cells = (row: HTMLElement) => within(row).getAllByRole("cell").map((c) => c.textContent);

test("each line begins with what it is", () => {
  const openssh = (more: Partial<NetworkUpdate> = {}) => whatToUpdate(update({ kind: "package", name: "openssh", distribution: "Ubuntu", atLeast: undefined, ...more }));
  expect(whatToUpdate(update())).toBe("nginx to 1.29.4");
  expect(whatToUpdate(update({ later: true }))).toBe("nginx to a version after 1.29.4");
  expect(whatToUpdate(update({ atLeast: undefined }))).toBe("nginx, no known fix");
  expect(openssh()).toBe("openssh from Ubuntu");
  expect(openssh({ without: "not yet" })).toBe("openssh from Ubuntu, no update yet");
  expect(openssh({ without: "no more", distribution: "Debian" })).toBe("openssh from Debian, updates ended for this release");
  expect(whatToUpdate(system())).toBe("Northgate Edge to 6.8.0");
  expect(whatToUpdate(update({ kind: "storage" }))).toBe("nginx on storage to 1.29.4, or its firmware");
  expect(whatToUpdate(update({ kind: "storage", atLeast: undefined }))).toBe("nginx on storage, or its firmware");
  expect(whatToUpdate(firmware())).toBe("Firmware of Northgate Networks access points");
  expect(whatToUpdate(firmware({ type: undefined }))).toBe("Firmware of Northgate Networks devices");
  expect(whatToUpdate(firmware({ maker: undefined, type: "webcam" }))).toBe("Firmware of cameras");
});

test("says what stays open, and what's there", () => {
  const stays = (open: number, openExploited = 0) => whatStays({ open, openExploited });
  expect([stays(1), stays(1200), stays(1, 1), stays(5, 1), stays(5, 5)]).toEqual([
    "1 stays open.", "1,200 stay open.", "1 stays open, and it's exploited.", "5 stay open, 1 of them exploited.", "5 stay open, all of them exploited.",
  ]);
  const parts = [part("OpenSSH", "8.1", { included: true }), part("OpenSSH", "9.6p1", { atLeast: "1:9.6p1-3" }), part("Boa", "")];
  expect(parts.map(whatIsThere)).toEqual(["OpenSSH 8.1 (included)", "OpenSSH 9.6p1 to 1:9.6p1-3", "Boa"]);
  expect(whatItHas(parts)).toBe("OpenSSH 8.1, OpenSSH 9.6p1 to 1:9.6p1-3, Boa");
});

test("ten lines, then all, each with its numbers", async () => {
  const user = userEvent.setup();
  const many = Array.from({ length: 13 }, (_, i) => update({ id: `u${i}`, name: `Server ${i + 1}` }));
  show([firmware({ id: "f", devices: 408, vulnerabilities: 1200, critical: 3, high: 1, exploited: 2, since: new Date(2026, 9, 12) }), update({ id: "p", open: 1, openExploited: 1 }), ...many]);
  const list = await table();
  const rows = () => within(list).getAllByRole("row").slice(1);
  expect(rows()).toHaveLength(10);
  expect(within(rows()[0]!).getByRole("button").textContent).toBe("Firmware of Northgate Networks access points");
  expect(cells(rows()[0]!)).toEqual(["408", "1,200", "3", "1", "2", "October 12"]);
  // On a phone, the names of the columns are gone.
  expect(within(rows()[0]!).getAllByRole("cell").map((c) => c.dataset.after ?? c.dataset.label)).toEqual(["devices", "vulnerabilities", "critical", "high", "Exploited", "First seen"]);
  // The update doesn't end the one that attackers use, and that's why it's so far up.
  expect(cells(rows()[1]!)).toEqual(["1", "3", "", "", "Stays open", ""]);
  expect(within(rows()[2]!).getAllByRole("cell")[0]!.dataset.after).toBe("device");
  screen.getByRole("button", { name: "Show 5 more" }).focus();
  await user.keyboard("{Enter}");
  expect(document.activeElement).toBe(within(list).getByRole("button", { name: "Server 9 to 1.29.4" }));
  expect(within(list).getByRole("button", { name: "Server 13 to 1.29.4" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /^Show/ })).toBeNull();
});

test("an exploited issue that remains open is visible even when another one is fixed", async () => {
  show([update({ exploited: 1, open: 3, openExploited: 2 })]);
  const list = await table();
  expect(within(list).getByText("1 fixed")).toBeTruthy();
  expect(within(list).getByText("2 still open")).toBeTruthy();
});

test("open rows refresh with the summary even if the count has stayed the same", async () => {
  // The shared test clock freezes Date.now(). Advance the summary's dataUpdatedAt along with the polling interval.
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"], now: Date.now() });
  try {
    let revision = 0;
    show([], {
      updates: async () => {
        revision++;
        return [update()];
      },
      updateDevices: async () => ({
        total: 1,
        devices: [{ id: String(revision), name: revision === 1 ? "before" : "after", ip: "", lastKnownIp: "198.51.100.7", parts: [] }],
      }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "nginx to 1.29.4" }));
    expect(await screen.findByRole("link", { name: "before" })).toBeTruthy();
    expect(screen.getByText("198.51.100.7").closest("td")!.textContent).toBe("Last known 198.51.100.7");
    await act(async () => { await vi.advanceTimersByTimeAsync(5 * 60_000); });
    expect(revision).toBe(2);
    expect(await screen.findByRole("link", { name: "after" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "before" })).toBeNull();
  } finally {
    cleanup();
    vi.useRealTimers();
  }
});

test("an opened line has exactly its devices, and asks for them only then", async () => {
  const user = userEvent.setup();
  const asked: [string, boolean][] = [];
  const all: UpdateDevices["devices"] = Array.from({ length: 23 }, (_, i) => ({ id: `d/${i}`, name: i === 1 ? "" : `sw-${i}`, ip: `192.0.2.${i}`, parts: [part("Northgate Edge", "6.7.1"), part("OpenSSH", "8.1", { included: true })] }));
  show([system({ id: "s", devices: 23, open: 14 }), firmware({ id: "f", devices: 3, probably: 1 })], {
    updateDevices: async (id, whole) => { asked.push([id, whole]); return { total: id === "s" ? 23 : 1, devices: id === "s" ? all.slice(0, whole ? 1000 : 20) : [{ id: "ap", name: "", ip: "", parts: [part("OpenSSH", "10.0")] }] }; },
  });
  const list = await table();
  expect(asked).toEqual([]);
  // The number of devices opens it, as any other place on the line does.
  fireEvent.click(within(list).getByText("23"));
  const devices = await within(list).findByRole("table", { name: "Devices, Northgate Edge to 6.8.0" });
  const rows = () => within(devices).getAllByRole("row").slice(1);
  expect(rows()).toHaveLength(20);
  expect(rows()[0]!.textContent).toBe("sw-0192.0.2.0Northgate Edge 6.7.1, OpenSSH 8.1");
  expect(within(rows()[1]!).getByRole("link").textContent).toBe("192.0.2.1");
  expect(within(rows()[0]!).getByRole("link").getAttribute("href")).toBe("/device/d%2F0/vulnerabilities");
  expect(within(list).getByText("14 stay open.")).toBeTruthy();
  expect(within(list).getByText("OpenSSH 8.1 (included)").closest("div")!.textContent).toBe("OpenSSH 8.1 (included)1 device");
  within(list).getByRole("button", { name: "Show all 23" }).focus();
  await user.keyboard(" ");
  await waitFor(() => expect(rows()).toHaveLength(23));
  expect(document.activeElement).toBe(within(devices).getByRole("link", { name: "sw-20" }));
  expect(within(list).queryByRole("button", { name: /^Show all/ })).toBeNull();
  expect(asked).toEqual([["s", false], ["s", true]]);

  fireEvent.click(within(list).getByRole("button", { name: "Firmware of Northgate Networks access points" }));
  expect(await within(list).findByRole("link", { name: "a device without a name" })).toBeTruthy();
  expect(within(list).getByText(/likely manufacturer/).textContent).toBe("For 1 device, the likely manufacturer is Northgate Networks.");
  expect((await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } })).violations.map((v) => v.id)).toEqual([]);
});

test("loading the rest of an update's devices leaves the focus where someone moved it", async () => {
  const user = userEvent.setup();
  const pending = Promise.withResolvers<void>();
  const devices = Array.from({ length: 21 }, (_, i) => ({ id: String(i), name: `sw-${i}`, ip: "", parts: [] }));
  show([update({ devices: devices.length })], {
    updateDevices: async (_, whole) => {
      if (whole) await pending.promise;
      return { total: devices.length, devices: whole ? devices : devices.slice(0, 20) };
    },
  });
  await user.click(await screen.findByRole("button", { name: "nginx to 1.29.4" }));
  (await screen.findByRole("button", { name: "Show all 21" })).focus();
  await user.keyboard("{Enter}");
  await screen.findByText("Loading more devices…");
  const earlier = screen.getByRole("link", { name: "sw-19" });
  earlier.focus();
  pending.resolve();
  await screen.findByRole("link", { name: "sw-20" });
  expect(document.activeElement).toBe(earlier);
});

test("says how many devices there are beyond those that it shows, and what if there's no answer", async () => {
  show([update({ devices: 5000 })], { updateDevices: async (_, whole) => ({ total: 5000, devices: [{ id: "d", name: whole ? "one of many" : "one", ip: "", parts: [] }] }) });
  fireEvent.click(await screen.findByRole("button", { name: "nginx to 1.29.4" }));
  fireEvent.click(await screen.findByRole("button", { name: "Show the first 1,000 of 5,000" }));
  expect(await screen.findByRole("link", { name: "one of many" })).toBeTruthy();
  expect(await screen.findByText("And 4,999 more")).toBeTruthy();
  cleanup();
  show([update()], { updateDevices: async () => { throw new Error("no answer"); } });
  fireEvent.click(await screen.findByRole("button", { name: "nginx to 1.29.4" }));
  expect(await screen.findByRole("button", { name: /again/i })).toBeTruthy();
});

test("how many may need one, as the search counts them", async () => {
  const asked: string[] = [];
  const sample = createSampleApi();
  show([update()], { count: async (request, signal) => { asked.push(request.query); return { ...(await sample.count(request, signal)), devices: 214 }; } });
  const link = await screen.findByRole("link", { name: "214 more devices" });
  expect(link.closest("p")!.textContent).toBe("214 more devices may need an update.");
  expect(new URL(link.getAttribute("href")!, "http://x").searchParams.get("q")).toBe(asked[0]);
});

test("nothing to update, nothing to compare with, and no answer", async () => {
  show([], { count: async () => ({ ...(await createSampleApi().count({ query: "", facets: [] })), devices: 1 }) });
  expect(await screen.findByText("No updates marked as likely.")).toBeTruthy();
  expect((await screen.findByRole("link", { name: "1 device" })).closest("p")!.textContent).toBe("1 device may need an update.");
  cleanup();
  show([], { vulnerabilityData: async () => ({ sources: [], exploitedWithoutSoftware: 0, attributions: [] }) });
  expect(await screen.findByText("There's nothing to compare it with yet")).toBeTruthy();
  cleanup();
  show(new Error("no answer"));
  expect(await screen.findByRole("button", { name: /again/i })).toBeTruthy();
});

test("the made-up network has some of its own, and each has as many devices as it says", async () => {
  const api = createSampleApi();
  const updates = await api.updates();
  expect(updates.length).toBeGreaterThan(2);
  expect(updates.some((u) => u.kind === "firmware")).toBe(true);
  for (const u of updates) expect([whatToUpdate(u), (await api.updateDevices(u.id, true)).devices.length]).toEqual([whatToUpdate(u), u.devices]);
});
