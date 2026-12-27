import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { ConnectionsSource, type Connection, type ConnectionsSource as Source } from "../../../api/connections";
import { page, renderApp, fakeAuth } from "../../../test/render";
import PersonPage from "../../person/PersonPage";
import { personPath } from "../../../parts/PersonLink";
import { SearchApiProvider } from "../data/context";
import { createSampleApi } from "../data/sample";
import { Network } from "../device/Network";
import { lasted } from "./OnTheNetwork";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

const at = (text: string) => new Date(`${text}:00`);
const office = { id: "site_office", name: "Office" };
const port = { site: office, port: { device: { id: "dev_sw_office", name: "sw-office" }, port: "Gi1/0/7" } };
const lobby = { site: office, accessPoint: { id: "dev_05", name: "ap-lobby" }, wifi: "Staff" };
const time = (from: string, to: string | undefined, more: Partial<Connection> = {}): Connection => ({
  from: at(from), to: to ? at(to) : undefined, orEarlier: false, orLater: false, places: [port], placeCount: 1, people: [], device: { id: "dev_14", name: "ws-alder" }, ...more,
});
const answers = (list: Connection[], more = false): Source => ({ device: async () => ({ list, more, within: 5 }), person: async () => ({ list, more, within: 5 }) });

async function onDevice(source: Source) {
  const api = createSampleApi();
  const device = await api.device("dev_14");
  renderApp([page("/", () => <SearchApiProvider value={api}><ConnectionsSource.Provider value={source}><Network device={device} /></ConnectionsSource.Provider></SearchApiProvider>)], { at: "/", auth: fakeAuth({ signedIn: { role: "admin" } }) });
  const table = await screen.findByRole("table", { name: "On the network" });
  return { table, rows: () => within(table).getAllByRole("row").slice(1).map((r) => [...r.children].map((c) => c.textContent)) };
}

test("says from when to when, how long, where and who", async () => {
  const { rows } = await onDevice(answers([
    time("2026-03-05T08:02", "2026-03-05T16:10", { places: [lobby], people: [{ account: "EXAMPLE\\alma", fullName: "Alma Reyes" }] }),
    time("2026-03-04T22:00", "2026-03-05T06:30"),
    time("2026-03-04T08:00", "2026-03-04T17:05", { orLater: true, orEarlier: true }),
    time("2026-03-03T08:00", "2026-03-03T08:02", { places: [{ site: office }] }),
    time("2026-03-02T08:00", "2026-03-02T09:00", { places: [], placeCount: 0 }),
  ]));
  expect(rows()).toEqual([
    ["March 5 at 8:02 AM", "4:10 PM", "8 hours 8 minutes", "ap-lobby, Wi-Fi Staff", "Alma Reyes"],
    ["March 4 at 10:00 PM", "March 5 at 6:30 AM", "8 hours 30 minutes", "Gi1/0/7 of sw-office", ""],
    ["March 4 at 8:00 AM or earlier", "5:05 PM or later", "at least 9 hours 5 minutes", "Gi1/0/7 of sw-office", ""],
    ["March 3 at 8:00 AM", "8:02 AM", "a few minutes", "Somewhere at Office", ""],
    ["March 2 at 8:00 AM", "9:00 AM", "1 hour", "Not known any more", ""],
  ].map((r) => r.map((c) => expect.stringMatching(new RegExp(`^${c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/^(March \d)/, "$1(, 2026)?").replace(/ /g, "\\s")}$`)))));
  // How exact that is stands behind the names of the two columns.
  expect(screen.getAllByTitle("To within about 5 minutes").map((th) => th.textContent)).toEqual(["From", "To"]);
  expect((await axe.run(document.body, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } })).violations).toEqual([]);
});

test("whoever is still here has no end, and nobody's name is there without a sign-in", async () => {
  const { table, rows } = await onDevice(answers([{ ...time("2026-03-05T08:02", undefined), from: new Date(Date.now() - 3 * 3_600_000) }]));
  expect(rows()[0]!.slice(1)).toEqual(["Still here", "3 hours", "Gi1/0/7 of sw-office"]);
  expect(within(table).queryByRole("columnheader", { name: "Signed in" })).toBeNull();
});

test("a port that kept its link is only said beside it, and adds no hours", async () => {
  const list = [
    time("2026-03-05T08:00", "2026-03-05T17:00", { pluggedIn: "still" }),
    time("2026-03-04T08:00", "2026-03-04T17:00", { pluggedIn: at("2026-03-05T08:00") }),
    time("2026-03-03T08:00", "2026-03-03T17:00", { pluggedIn: at("2026-03-03T18:30"), orLater: true }),
  ];
  const { rows } = await onDevice(answers(list));
  expect(rows().map((r) => r.slice(1, 3).map((c) => c!.replaceAll("\u202f", " ")))).toEqual([
    ["5:00 PMstill plugged in", "9 hours"],
    [expect.stringMatching(/^5:00 PMplugged in until March 5(, 2026)? at 8:00 AM$/), "9 hours"],
    ["5:00 PMplugged in until 6:30 PM or later", "9 hours"],
  ]);
});

test("a person's times don't say that anything was plugged in", async () => {
  const api = createSampleApi();
  renderApp([page("/person", () => <SearchApiProvider value={api}><ConnectionsSource.Provider value={answers([time("2026-03-05T08:00", "2026-03-05T17:00", { pluggedIn: "still", orLater: false })])}><PersonPage /></ConnectionsSource.Provider></SearchApiProvider>)], { at: personPath("EXAMPLE\\alma"), auth: fakeAuth({ signedIn: { role: "admin" } }) });
  const table = await screen.findByRole("table", { name: "On the network" });
  expect(table.textContent).not.toContain("plugged in");
  expect(table.textContent).toContain("9 hours");
});

test("several places open, and only another site than usual is named", async () => {
  const lab = { site: { id: "site_lab", name: "Lab" } };
  const { table, rows } = await onDevice(answers([time("2026-03-06T08:02", "2026-03-06T16:10"), time("2026-03-05T08:02", "2026-03-05T16:10", { places: [lobby, port], placeCount: 12 }), time("2026-03-04T08:02", "2026-03-04T16:10", { places: [lab] }), time("2026-03-03T08:02", "2026-03-03T16:10", { places: [{ ...port, ...lab }] })]));
  const more = within(table).getByRole("button", { name: "and 11 more" });
  expect(more.closest("td")!.textContent).toBe("ap-lobby, Wi-Fi Staff and 11 more");
  fireEvent.click(more);
  expect(within(more.closest("td")!).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["Gi1/0/7 of sw-office", "10 more places"]);
  expect(more.getAttribute("aria-expanded")).toBe("true");
  expect(rows().slice(2).map((r) => r[3])).toEqual(["Somewhere at Lab", "Gi1/0/7 of sw-office, at Lab"]);
});

test("asks for more once, and keeps what's there until then", async () => {
  const asked: number[] = [];
  const list = [time("2026-03-05T08:02", "2026-03-05T16:10")];
  await onDevice({ ...answers([]), device: async (_, limit) => { asked.push(limit); return { list: limit > 20 ? [...list, time("2026-03-04T08:02", "2026-03-04T16:10")] : list, more: limit <= 20, within: 5 }; } });
  fireEvent.click(screen.getByRole("button", { name: "Show more" }));
  await waitFor(() => expect(screen.getAllByRole("row")).toHaveLength(3));
  expect(asked).toEqual([20, 200]);
  expect(screen.queryByRole("button", { name: "Show more" })).toBeNull();
});

test("a person's page has the times over all of their devices", async () => {
  const api = createSampleApi();
  renderApp([page("/person", () => <SearchApiProvider value={api}><PersonPage /></SearchApiProvider>)], { at: personPath("EXAMPLE\\alma"), auth: fakeAuth({ signedIn: { role: "admin" } }) });
  const table = await screen.findByRole("table", { name: "On the network" });
  expect(within(table).getAllByRole("link", { name: "ws-alder" })[0]!.getAttribute("href")).toBe("/device/dev_14");
  expect(within(table).queryByRole("columnheader", { name: "Signed in" })).toBeNull();
});

test("lengths of time", () => {
  const minute = 60_000;
  expect([0, 4, 5, 60, 61, 1440, 1501, 3 * 1440 + 125].map((m) => lasted(m * minute))).toEqual(["a few minutes", "a few minutes", "5 minutes", "1 hour", "1 hour 1 minute", "1 day", "1 day 1 hour", "3 days 2 hours"]);
});
