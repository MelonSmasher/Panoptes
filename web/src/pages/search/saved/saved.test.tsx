import { Code, ConnectError } from "@connectrpc/connect";
import { act, cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { createSampleTrends } from "../../trends/data/sample";
import type { Trend } from "../../trends/data/types";
import { createSampleApi } from "../data/sample";
import { renderSearch, resultsFor } from "../testing";

const trend = (id: string, firstDay = "2026-01-05"): Trend => ({ id, name: id, search: { id, name: id }, filters: [], firstDay, lastDay: firstDay });
const row = async (name: string) => (await screen.findByRole("heading", { level: 2, name })).closest("li")!;

describe("the home page", () => {
  const list = async () => within(await screen.findByRole("region", { name: "Saved searches" }));
  const entry = async (name: string) => (await list()).getByRole("link", { name }).closest("li")!;

  test("has each search that asks for it, with how many devices it finds", async () => {
    renderSearch("/");
    const soon = await entry("Certificates that expire soon");
    await waitFor(() => expect(soon.textContent).toMatch(/^3Certificates that expire soon/));
    expect(within(soon).getByRole("link", { name: "Certificates that expire soon" }).getAttribute("href")).toBe(`/?${new URLSearchParams({ q: "ssl.cert.expires:<30d last_seen:<30d" })}`);
    expect((await list()).queryByText("Printers")).toBeNull();
    expect((await list()).getByRole("link", { name: "All saved searches" }).getAttribute("href")).toBe("/searches");
  });

  test("one that's counted every day says how that changed in a week, and leads to its chart", async () => {
    const course = vi.fn(createSampleTrends().course);
    renderSearch("/", {}, undefined, { course });
    const remote = await entry("Remote desktops");
    const change = await within(remote).findByRole("link", { name: /this week$|^Same as last week$/ });
    expect(change.getAttribute("href")).toBe("/trends?of=saved_remote");
    // From a week ago until today, however many days the chart shows.
    const [{ period }] = course.mock.calls[0]!;
    expect(Date.parse(period.until) - Date.parse(period.from)).toBe(7 * 86_400_000);
    expect(screen.getAllByRole("link", { name: /this week$|^Same as last week$/ })).toHaveLength(1);
  });

  test.each([
    [9, "Same as last week"],
    [4, "5 more this week"],
    [1_209, "1,200 fewer this week"],
  ])("with %d a week ago, it says %j", async (before, words) => {
    const sample = createSampleTrends();
    renderSearch("/", {}, undefined, {
      async course(request) {
        const found = await sample.course(request);
        const [line] = found.period.lines;
        return { ...found, period: { ...found.period, lines: [{ ...line!, devices: [before, ...line!.devices.slice(1)] }] } };
      },
    });
    expect(await within(await entry("Remote desktops")).findByRole("link", { name: words })).toBeTruthy();
  });

  test("they work without trends: before the first count, and if there are none", async () => {
    const course = vi.fn(createSampleTrends().course);
    renderSearch("/", {}, undefined, { course, trends: async () => ({ keptDays: 9, trends: [trend("saved_remote", "")] }) });
    const remote = await entry("Remote desktops");
    await waitFor(() => expect(remote.textContent).toMatch(/^9/));
    expect(course).not.toHaveBeenCalled();
  });

  test("a failure of the trends isn't one of the home page", async () => {
    renderSearch("/", {}, undefined, { trends: () => Promise.reject(new ConnectError("no", Code.PermissionDenied)) });
    const remote = await entry("Remote desktops");
    await waitFor(() => expect(remote.textContent).toMatch(/^9/));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  test("many searches don't ask for as many trends", async () => {
    const [search] = await createSampleApi().saved();
    const saved = Array.from({ length: 30 }, (_, i) => ({ ...search!, id: `s${i}`, settings: { ...search!.settings, name: `Search ${i}`, tile: true }, problem: undefined }));
    const course = vi.fn(createSampleTrends().course);
    renderSearch("/", { saved: async () => saved }, undefined, { course: (request) => course({ ...request, trendId: "saved_remote" }), trends: async () => ({ keptDays: 9, trends: saved.map((s) => trend(s.id)) }) });
    await waitFor(() => expect(screen.getAllByRole("link", { name: /this week$|^Same as last week$/ })).toHaveLength(12));
    expect(course).toHaveBeenCalledTimes(12);
  });

  test("a search that no longer works leads to where it can be fixed", async () => {
    const [search] = await createSampleApi().saved();
    const count = vi.fn(createSampleApi().count);
    renderSearch("/", { count, saved: async () => [{ ...search!, settings: { ...search!.settings, name: "Broken", tile: true }, normalized: "vlan:3", problem: "there's no vlan" }] });
    const broken = await entry("Broken");
    expect(broken.textContent).toBe("–BrokenNeeds fixing");
    expect(within(broken).getByRole("link").getAttribute("href")).toBe("/searches");
    expect(count.mock.calls.some(([request]) => request.query === "vlan:3")).toBe(false);
  });

  test("a server that keeps no searches has none to show, and that's no failure", async () => {
    renderSearch("/", { saved: () => Promise.reject(new ConnectError("not yet", Code.Unimplemented)) });
    await screen.findByRole("heading", { name: "Needs a look" });
    expect(screen.queryByRole("heading", { name: "Saved searches" })).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("list", { name: "Searches to start with" })).toBeTruthy();
  });
});

describe("saving a search", () => {
  test("keeps it, and says so from then on", async () => {
    const user = userEvent.setup();
    const save = vi.fn(createSampleApi().save);
    const sample = createSampleApi();
    save.mockImplementation(sample.save);
    renderSearch(resultsFor("vendor:northgate"), { save, saved: sample.saved });
    await user.click(await screen.findByRole("button", { name: "Save the results" }));
    await user.keyboard(" Network gear {Tab}Switches and routers");
    await user.click(screen.getByLabelText("Show it on the home page"));
    await user.click(screen.getByRole("button", { name: "Save the search" }));
    const link = await screen.findByRole("link", { name: "Saved as Network gear" });
    expect(link.getAttribute("href")).toBe("/searches");
    expect(save).toHaveBeenCalledWith({
      name: "Network gear",
      description: "Switches and routers",
      query: "vendor:northgate",
      shared: false,
      tile: true,
    });
    expect(screen.queryByRole("button", { name: "Save the results" })).toBeNull();
  });

  test("a name that's taken can be changed", async () => {
    const user = userEvent.setup();
    renderSearch(resultsFor("vendor:northgate"));
    await user.click(await screen.findByRole("button", { name: "Save the results" }));
    await user.keyboard("not seen lately");
    await user.click(screen.getByLabelText("Share it with everybody"));
    await user.click(screen.getByRole("button", { name: "Save the search" }));
    expect((await screen.findByRole("alert")).textContent).toBe("There's already a search called not seen lately.");
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("not seen lately");
  });
});

describe("the list", () => {
  test("says whose each one is, and what it's used for", async () => {
    renderSearch("/searches");
    expect((await row("Cameras at the warehouse")).textContent).toContain("Shared by you, on the home page, used by 1 alert rule. Alert on it");
    expect((await row("Dashboards")).textContent).toContain("Only you can see it");
    expect((await row("Printers")).textContent).toContain("Came with Panoptes");
    // A private search can't be alerted on.
    expect(within(await row("Dashboards")).queryByRole("link", { name: /Alert on it/ })).toBeNull();
    expect(within(await row("Printers")).getByRole("link", { name: /^Alert on it/ }).getAttribute("href")).toBe("/monitor/rules/add?search=saved_printers");
  });

  test("one can be changed, and its query is checked", async () => {
    const user = userEvent.setup();
    renderSearch("/searches");
    await user.click(await screen.findByRole("button", { name: "Edit Printers" }));
    const query = screen.getByLabelText<HTMLInputElement>("Query");
    await user.clear(query);
    await user.type(query, "country:US");
    await user.click(screen.getByRole("button", { name: "Save the search" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/^The query needs fixing: /);
    await user.clear(query);
    await user.type(query, "port:631{Enter}");
    await screen.findByText("Saved Printers.");
    expect((await row("Printers")).textContent).toContain("port:631");
  });

  test("one that an alert rule uses can't be deleted, and others can", async () => {
    const user = userEvent.setup();
    renderSearch("/searches");
    await user.click(await screen.findByRole("button", { name: "Delete Cameras at the warehouse" }));
    await user.click(screen.getByRole("button", { name: "Delete the search" }));
    expect((await screen.findByRole("alert")).textContent).toContain("An alert rule uses this search.");
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByRole("button", { name: "Delete Dashboards" }));
    await user.click(screen.getByRole("button", { name: "Delete the search" }));
    await screen.findByText("Deleted Dashboards.");
    expect(screen.queryByRole("heading", { name: "Dashboards" })).toBeNull();
  });

  test("one that's counted every day shows how that went, and says what goes with it", async () => {
    const user = userEvent.setup();
    renderSearch("/searches", {}, undefined, { trends: async () => ({ keptDays: 400, trends: [trend("saved_remote"), trend("saved_gone", "")] }) });
    const remote = await row("Remote desktops");
    await within(remote).findByRole("link", { name: /^30 days, up to 9: saved_remote/ });
    await user.click(screen.getByRole("button", { name: "Delete Remote desktops" }));
    expect(screen.getByText(/^Its daily numbers since January 5(, 2026)? are deleted too, and nobody can work them out again\.$/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByRole("button", { name: "Delete Not seen lately" }));
    expect(screen.getByText("It isn't counted every day any more, either.")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByRole("button", { name: "Delete Dashboards" }));
    expect(screen.queryByText(/every day|daily/)).toBeNull();
  });

  test("one that can't be counted any more says why, once", async () => {
    const [search] = await createSampleApi().saved();
    const broken = { ...search!, problem: "it's gone" };
    const both = { ...trend(search!.id), problem: "it's gone" };
    renderSearch("/searches", { saved: async () => [broken] }, undefined, { trends: async () => ({ keptDays: 400, trends: [both] }) });
    expect((await row(search!.settings.name)).textContent).toContain("It doesn't work any more: it's gone");
    expect(screen.queryByText(/isn't counted every day any more/)).toBeNull();
    cleanup();
    renderSearch("/searches", { saved: async () => [search!] }, undefined, { trends: async () => ({ keptDays: 400, trends: [{ ...both, problem: "no filter <i>x</i>" }] }) });
    await waitFor(async () => expect((await row(search!.settings.name)).textContent).toContain("It isn't counted every day any more: no filter <i>x</i>"));
  });

  test("a chart is only asked for once it's about to be seen", async () => {
    type See = (entries: { isIntersecting: boolean }[]) => void;
    const watched = new Map<Element, See>(); // links are watched too, by the router
    vi.stubGlobal("IntersectionObserver", class {
      constructor(private see: See) {}
      observe(element: Element) {
        watched.set(element, this.see);
      }
      disconnect() {}
    });
    const chart = () => watched.get(document.querySelector(".trendof")!);
    const [search] = await createSampleApi().saved();
    const course = vi.fn(createSampleTrends().course);
    renderSearch("/searches", { saved: async () => [search!] }, undefined, { course: (request) => course({ ...request, trendId: "saved_remote" }), trends: async () => ({ keptDays: 400, trends: [trend(search!.id)] }) });
    await waitFor(() => expect(chart()).toBeDefined());
    expect(course).not.toHaveBeenCalled();
    act(() => chart()!([{ isIntersecting: false }]));
    expect(course).not.toHaveBeenCalled();
    act(() => chart()!([{ isIntersecting: true }]));
    await waitFor(() => expect(course).toHaveBeenCalledTimes(1));
    vi.unstubAllGlobals();
  });

  test("if nobody knows whether it's counted, the numbers are mentioned anyway", async () => {
    const user = userEvent.setup();
    renderSearch("/searches", {}, undefined, { trends: () => Promise.reject(new ConnectError("no", Code.PermissionDenied)) });
    await user.click(await screen.findByRole("button", { name: "Delete Dashboards" }));
    expect(screen.getByText("If it's counted every day, those numbers are deleted too.")).toBeTruthy();
  });

  test("one that somebody else shares can only be run", async () => {
    const [search] = await createSampleApi().saved();
    renderSearch("/searches", {
      saved: async () => [{ ...search!, editable: false, owner: { id: "u2", name: "<b>kit</b>" }, settings: { ...search!.settings, name: "<i>x</i>" }, problem: "it's <u>gone</u>" }],
    });
    const only = await row("<i>x</i>");
    expect(within(only).queryByRole("button")).toBeNull();
    expect(only.textContent).toContain("Shared by <b>kit</b>");
    expect(only.textContent).toContain("It doesn't work any more: it's <u>gone</u>");
    expect(only.querySelector("b, i, u")).toBeNull();
    // There's nothing to run, and an empty query would find every device.
    expect(within(only).queryByRole("link", { name: "<i>x</i>" })).toBeNull();
  });
});

describe("downloading results", () => {
  test("offers devices and services, as either kind of file", async () => {
    const user = userEvent.setup();
    const exportUrl = vi.fn(({ format, per }: { format: string; per: string }) => `/file.${per}.${format}`);
    renderSearch(resultsFor("vendor:northgate"), { exportUrl });
    await user.click(await screen.findByRole("button", { name: "Download the results" }));
    const link = screen.getByRole("link", { name: "CSV of the services" });
    expect([link.getAttribute("href"), link.getAttribute("download")]).toEqual(["/file.service.csv", "panoptes-services.csv"]);
    expect(exportUrl).toHaveBeenCalledWith({ query: "vendor:northgate", format: "json", per: "device" });
    expect(screen.queryByText(/A download stops at/)).toBeNull();
  });

  test("says when it won't have everything", async () => {
    const user = userEvent.setup();
    const sample = createSampleApi();
    renderSearch(resultsFor(""), { search: async (request) => ({ ...(await sample.search(request)), devices: 12_345, exportLimit: 10_000 }) });
    await user.click(await screen.findByRole("button", { name: "Download the results" }));
    expect(screen.getByText(/^The search finds 12,345 devices\. A download stops at the 10,000/)).toBeTruthy();
  });

  test("there's nothing to download or to break down without a device", async () => {
    renderSearch(resultsFor("vendor:nobody"));
    await screen.findByRole("heading", { name: "No device matches" });
    expect(screen.queryByRole("button", { name: "Download the results" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Break it down" })).toBeNull();
    expect(screen.getByRole("button", { name: "Save the results" })).toBeTruthy();
  });
});
