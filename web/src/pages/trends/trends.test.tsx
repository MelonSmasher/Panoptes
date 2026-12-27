import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { utcDayWords } from "../../parts/dates";
import type { Role } from "../../auth/auth";
import { fakeAuth, page, renderApp } from "../../test/render";
import { SearchApiProvider } from "../search/data/context";
import { createSampleApi } from "../search/data/sample";
import { createSampleTrends } from "./data/sample";
import { TrendsApiProvider } from "./data/source";
import type { Course, TrendsApi } from "./data/types";
import { addDays, today } from "./days";
import { summary } from "./plot";
import Spark from "./Spark";
import TrendsPage, { startOf } from "./TrendsPage";

function renderTrends(at = "/trends", overrides: Partial<TrendsApi> = {}, role: Role = "admin") {
  const [api, search] = [{ ...createSampleTrends(), ...overrides }, createSampleApi()];
  return renderApp(
    [page("/trends", () => <SearchApiProvider value={search}><TrendsApiProvider value={api}><TrendsPage /></TrendsApiProvider></SearchApiProvider>)],
    { at, auth: fakeAuth({ signedIn: { role } }) },
  );
}

const last = today();
const days = [3, 2, 1, 0].map((n) => ({ day: addDays(last, -n), counted: n === 2 ? undefined : new Date(), complete: n > 0, outages: [] as Course["period"]["days"][number]["outages"] }));
const course = (devices: (number | undefined)[], more: Partial<Course> = {}): Course => ({
  period: { days, lines: [{ value: "v", label: "Active", query: "status:active", devices, average: 5 }] },
  changes: [],
  ...more,
});

/** The bars of a chart of four days, by the day that they're at. */
const barsOf = (chart: HTMLElement) => [...chart.querySelectorAll(".bars-of__day, .bars-of__part")].map((b) => `${Math.floor(Number(b.getAttribute("x")) / 250)} ${b.getAttribute("class")!.replace("bars-of__", "")}`);

/** Points at a place in a chart that's 400 pixels wide. */
function pointAt(chart: HTMLElement, clientX: number) {
  const plot = chart.querySelector("svg")!.parentElement!;
  plot.getBoundingClientRect = () => ({ left: 0, width: 400 }) as DOMRect;
  fireEvent.pointerMove(plot, { clientX });
  return plot;
}

describe("the charts", () => {
  test("there's one for each value, which says what it shows", async () => {
    renderTrends();
    const chart = await screen.findByRole("figure", { name: /^Seen that day: 53 on / });
    expect(within(chart).getByRole("link", { name: "Seen that day" }).getAttribute("href")).toBe("/?q=status%3Aactive");
    expect(screen.getAllByRole("figure")).toHaveLength(3);
  });

  test("a day that nobody counted is a gap, and never 0", async () => {
    renderTrends("/trends", { course: async () => course([4, undefined, 6, 7]) });
    const chart = await screen.findByRole("figure", { name: "Active: 7 on " + utcDayWords(new Date(last)) + ", so far, between 4 and 7, 5 on average" });
    // Solid for the days that are over, and hollow for today.
    expect(barsOf(chart)).toEqual(["0 day", "2 day", "3 part"]);
    expect(screen.getByText("A gap is a day without a count.")).toBeTruthy();
    expect(screen.queryByText(/[Nn]ot listed/)).toBeNull();
    const table = screen.getByRole("table", { name: "Devices by status", hidden: true });
    expect(within(table).getAllByRole("cell", { hidden: true }).map((c) => c.textContent)).toEqual(["7", "6", "Nobody counted", "4"]);
  });

  test("a drop on a day without an eye is explained, and so is a changed search", async () => {
    const out = days.map((d, i) => (i === 2 ? { ...d, outages: [{ eye: "eye-2", site: "Lab", minutes: 20 }, { eye: "<b>eye</b>", site: "Office", minutes: 90 }] } : d));
    renderTrends("/trends", { course: async () => ({ ...course([4, 5, 1, 5], { changes: [{ day: days[1]!.day, query: "port:22" }] }), period: { ...course([4, 5, 1, 5]).period, days: out } }) });
    expect((await screen.findByText(/On the days with a mark below them, an eye was offline/)).textContent).toMatch(/: <b>eye<\/b> for 2 hours and eye-2 for 20 minutes on [A-Z][a-z]+ \d+(, \d{4})?\.$/);
    expect(document.querySelectorAll(".bars-of__outage")).toHaveLength(1);
    expect(document.querySelectorAll(".bars-of__change")).toHaveLength(1);
    expect(screen.getByText(/The search was changed on/).textContent).toContain("port:22");
    expect(document.querySelector("main b")).toBeNull();
  });

  test("a number that was too small to keep isn't one that nobody counted", async () => {
    const some = days.map((d) => ({ ...d, counted: new Date() }));
    renderTrends("/trends?of=vendor", { course: async () => ({ ...course([4, undefined, 6, undefined]), period: { ...course([4, undefined, 6, undefined]).period, days: some } }) });
    const chart = await screen.findByRole("figure");
    pointAt(chart, 150);
    expect(chart.querySelector(".trend__when")!.textContent).toMatch(/: not listed$/);
    expect(screen.getByText("A gap is a day without a count.")).toBeTruthy();
    expect(screen.queryByText(/nobody counted/)).toBeNull();
  });

  test("the time before has its own gaps and outages, so that they don't look like growth", async () => {
    const { period } = course([4, 5, 6, 7]);
    const before = {
      days: days.map((d, i) => ({ ...d, day: addDays(d.day, -4), counted: i === 1 ? undefined : new Date(), complete: true, outages: i === 0 ? [{ eye: "eye-1", site: "Office", minutes: 600 }] : [] })),
      lines: [{ ...period.lines[0]!, devices: [1, undefined, 3, 4] }],
    };
    renderTrends("/trends?compare=1", { course: async () => ({ period: { ...period, days: days.map((d) => ({ ...d, counted: new Date() })) }, compared: before, changes: [] }) });
    expect((await screen.findByText(/In the time before, an eye was offline too/)).textContent).toMatch(/: eye-1 for 10 hours on /);
    expect(screen.queryByText(/On the days with a mark/)).toBeNull();
    expect(screen.getByText("A gap is a day without a count.")).toBeTruthy();
    const table = screen.getByRole("table", { name: "Devices by status, the time before", hidden: true });
    expect(within(table).getAllByRole("cell", { hidden: true }).map((c) => c.textContent)).toEqual(["4", "3", "Nobody counted", "1"]);
  });

  test("only product counts explain what a proxy can pass on", async () => {
    const make = (id: string, filters: string[]) => ({ id, name: id, filters, firstDay: days[0]!.day, lastDay: last });
    const trends = [make("product", []), { ...make("tracked", ["product", "site"]), search: { id: "tracked", name: "Mine" } }];
    for (const [where, included] of [["product", true], ["tracked&by=product", true], ["tracked&by=site", false]] as const) {
      renderTrends("/trends?of=" + where, { trends: async () => ({ keptDays: 400, trends }), course: async () => course([4, 5, 6, 7]) });
      await screen.findByRole("figure");
      expect(Boolean(screen.queryByText(/responses passed on by reverse proxies/))).toBe(included);
      cleanup();
    }
  });

  test("the notes say what the numbers are about", async () => {
    const lines = Array.from({ length: 10 }, (_, i) => ({ value: `v${i}`, label: `Vendor ${i}`, query: `vendor:v${i}`, devices: [1, 1, 1, 1], average: 1 }));
    renderTrends("/trends?of=vendor", { course: async () => ({ period: { days, lines }, changes: [] }) });
    await screen.findByText("These are the 10 with the most devices.");
  });

  test("a tracked search has what it found when it ran", async () => {
    renderTrends("/trends?of=saved_remote");
    await screen.findAllByRole("figure");
    expect(screen.queryByText(/with the most devices/)).toBeNull();
  });

  test("new devices of the whole period aren't behind the number of one day", async () => {
    renderTrends("/trends?of=changes&days=7");
    const chart = await screen.findByRole("figure", { name: /^New: / });
    expect(within(chart).getAllByRole("link").map((a) => a.textContent)).toEqual(["Find those of all 7 days : New"]);
  });

  test("a day that wasn't counted to its end looks like it, also once others follow", async () => {
    const some = days.map((d, i) => ({ ...d, counted: new Date(), complete: i !== 1 && i !== 3 }));
    const { period } = course([4, 2, 6, 7]);
    const before = { days: some.map((d, i) => ({ ...d, day: addDays(d.day, -4), complete: i !== 0 })), lines: [{ ...period.lines[0]!, devices: [1, 2, 3, 4] }] };
    renderTrends("/trends", { course: async () => ({ period: { ...period, days: some }, compared: before, changes: [] }) });
    const chart = await screen.findByRole("figure");
    expect(barsOf(chart)).toEqual(["0 day", "1 part", "2 day", "3 part"]);
    // The time before has a mark across each of them.
    expect(chart.querySelectorAll(".bars-of__before")).toHaveLength(4);
    const long = (day: string) => utcDayWords(new Date(day));
    // Only days on the chart have bars.
    expect(screen.getByText(/A hollow bar is a day that wasn't counted to the end/).textContent).toMatch(new RegExp(`: ${long(some[1]!.day)}\\.$`));
    expect(screen.getByText(`In the time before, ${long(before.days[0]!.day)} wasn't counted to the end.`)).toBeTruthy();
    const table = screen.getByRole("table", { name: "Devices by status", hidden: true });
    expect(within(table).getAllByRole("rowheader", { hidden: true }).map((c) => c.textContent)).toEqual([`${long(last)}, so far`, long(some[2]!.day), `${long(some[1]!.day)}, counted in part`, long(some[0]!.day)]);

    pointAt(chart, 150);
    expect(chart.querySelector(".trend__when")!.textContent).toMatch(/, counted in part, and 2 before$/);
    // The others step back.
    expect(chart.querySelectorAll(".bars-of__rest")).toHaveLength(3);
    pointAt(chart, 0);
    expect(chart.querySelector(".trend__when")!.textContent).toMatch(/\d, and 1 before, counted in part$/);
  });

  test("a search that was changed in the time before has no line to point to", async () => {
    const before = { days: days.map((d) => ({ ...d, day: addDays(d.day, -4) })), lines: course([1, 2, 3, 4]).period.lines };
    renderTrends("/trends?compare=1", { course: async () => ({ ...course([4, 5, 6, 7]), compared: before, changes: [{ day: before.days[1]!.day, query: "port:22" }] }) });
    expect((await screen.findByText(/The search was changed on/)).textContent).toMatch(/, in the time before\. Since then it's port:22/);
    expect(document.querySelector(".bars-of__change")).toBeNull();
    // Whoever can't point at the chart hears about the time before, too.
    expect(screen.getByRole("figure").getAttribute("aria-label")).toMatch(/\. In the time before, between 1 and 4, 5 on average$/);
  });

  test("pointing at a day shows it in every chart", async () => {
    renderTrends("/trends?days=7");
    const [first, second] = await screen.findAllByRole("figure");
    const plot = pointAt(first!, 0);
    const day = new Intl.DateTimeFormat("en", { month: "short", day: "numeric", timeZone: "UTC" }).format(Date.parse(addDays(last, -6)));
    for (const chart of [first!, second!]) expect(chart.querySelector(".trend__when")!.textContent).toContain(day);
    fireEvent.pointerLeave(plot);
    expect(first!.querySelector(".trend__when")!.textContent).toContain("so far");
  });
});

test("what's shown is in the address", async () => {
  const user = userEvent.setup();
  const ask = vi.fn(createSampleTrends().course);
  const app = renderTrends("/trends?of=port&days=90", { course: ask });
  await screen.findByRole("figure", { name: /^80\/tcp/ });
  await user.click(screen.getByLabelText("Compare with the 90 days before"));
  await waitFor(() => expect(app.location()).toBe("/trends?of=port&days=90&compare=1"));
  await waitFor(() => expect(ask.mock.calls.at(-1)![0]).toEqual({
    trendId: "port", filter: "", period: { from: addDays(last, -89), until: last }, compareWith: { from: addDays(last, -179), until: addDays(last, -90) },
  }));
  await user.selectOptions(screen.getByLabelText("What"), "Remote desktops");
  await user.selectOptions(await screen.findByLabelText("Broken down by"), "site");
  await screen.findByRole("figure", { name: /^Office/ });
  expect(app.location()).toBe("/trends?of=saved_remote&days=90&compare=1&by=site");
});

describe("what changed between two days", () => {
  test("leads to the devices", async () => {
    renderTrends("/trends", {
      compare: async () => ({ from: days[0], until: days[2], more: true, newQuery: "first_seen:>x", goneQuery: "", differences: [{ trendId: "port", filter: "", value: "22/tcp", label: "22/tcp", before: 1200, after: 1210, query: "port:22", newQuery: "port:22 first_seen:>x" }, { trendId: "site", filter: "", value: "a", label: "A", before: 5, after: 2, query: "", newQuery: "" }] }),
    });
    const table = await screen.findByRole("table", { name: "What changed" });
    expect(within(table).getAllByRole("row").slice(1).map((r) => r.textContent)).toEqual([
      "22/tcp Devices by open port1,2001,210+10 See the new ones of 22/tcp",
      "A Devices by site52\u22123",
    ]);
    expect(screen.getByRole("link", { name: "seen for the first time" }).getAttribute("href")).toBe("/?q=first_seen%3A%3Ex");
    expect(screen.queryByRole("link", { name: "haven't been seen again" })).toBeNull();
  });

  test("says if one of them wasn't counted to its end", async () => {
    const compare = vi.fn<TrendsApi["compare"]>(async () => ({ from: { ...days[0]!, complete: false }, until: days[3], more: false, newQuery: "", goneQuery: "", differences: [] }));
    renderTrends("/trends", { compare });
    expect((await screen.findByText(/wasn't counted to its end/)).textContent).toMatch(/^[A-Z][a-z]+ \d+(, \d{4})? wasn't counted to its end\.$/);
    expect(screen.getByText("Today isn't over yet.")).toBeTruthy();
  });

  test("the days have to be in order", async () => {
    renderTrends();
    fireEvent.change(await screen.findByLabelText("From the end of"), { target: { value: last } });
    expect(screen.getByRole("alert").textContent).toBe("The first day has to be before the second one.");
  });
});

describe("tracked searches", () => {
  const entry = async (name: string) => (await screen.findByRole("heading", { level: 3, name })).closest("li")!;

  test("one can be added, broken down", async () => {
    const user = userEvent.setup();
    const track = vi.fn(async () => {});
    renderTrends("/trends", { track });
    await user.click(await screen.findByRole("button", { name: "Track a search" }));
    const search = await screen.findByLabelText<HTMLSelectElement>("Search", { selector: "select" });
    await user.click(await screen.findByLabelText("site"));
    await user.click(screen.getByLabelText("vendor"));
    await user.click(screen.getByRole("button", { name: "Track it" }));
    await screen.findByText(/It's counted from today on/);
    expect(track).toHaveBeenCalledWith(search.value, ["site", "vendor"], []);
  });

  test("one that's tracked keeps what it has, unless somebody means to delete it", async () => {
    const user = userEvent.setup();
    const track = vi.fn(async () => {});
    renderTrends("/trends", { track });
    await user.click(await screen.findByRole("button", { name: "Track a search" }));
    const search = await screen.findByLabelText<HTMLSelectElement>("Search", { selector: "select" });
    expect(search.value).not.toBe("saved_remote");
    await user.selectOptions(search, "Remote desktops, tracked already");
    const site = await screen.findByLabelText<HTMLInputElement>("site");
    expect(site.checked).toBe(true);
    await user.click(screen.getByLabelText("vendor"));
    expect(screen.queryByText(/are deleted/)).toBeNull();
    await user.click(site);
    expect(screen.getByText("The numbers by site so far are deleted for good.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    await user.click(site);
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/^Saved\./);
    expect(track).toHaveBeenCalledWith("saved_remote", ["vendor", "site"], []);
  });

  test("a filter that somebody unticks is really gone", async () => {
    const user = userEvent.setup();
    renderTrends();
    expect((await entry("Remote desktops")).textContent).toContain(", by site");
    await user.click(await screen.findByRole("button", { name: "Track a search" }));
    await user.selectOptions(await screen.findByLabelText("Search", { selector: "select" }), "Remote desktops, tracked already");
    await user.click(await screen.findByLabelText("site"));
    await user.click(screen.getByLabelText("vendor"));
    await user.click(screen.getByRole("button", { name: "Save, and delete those numbers" }));
    await screen.findByText("Saved, and the numbers by site are deleted.");
    await waitFor(async () => expect((await entry("Remote desktops")).textContent).toMatch(/, by vendor(?!.*site)/));
  });

  test("one that can't be counted any more says why, wherever it is", async () => {
    const sample = createSampleTrends();
    const { trends, keptDays } = await sample.trends();
    const problem = "there's no filter called <b>x</b>.";
    renderTrends("/trends?of=saved_remote", { trends: async () => ({ keptDays, trends: trends.map((t) => (t.id === "saved_remote" ? { ...t, problem } : t)) }) });
    const said = await screen.findAllByText(/^It isn't counted any more/);
    // Above its chart, and in the list of all of them.
    expect(said.map((p) => p.textContent)).toEqual(Array(2).fill("It isn't counted any more: there's no filter called <b>x</b>. See your saved searches"));
    expect(document.querySelector("main b")).toBeNull();
    // What was counted before is still there.
    expect(await screen.findByText("The numbers as a table")).toBeTruthy();
  });

  test("one that never could be counted doesn't promise that it will be", async () => {
    const { trends, keptDays } = await createSampleTrends().trends();
    const never = { id: "s", name: "Mine", search: { id: "s", name: "Mine" }, filters: [], firstDay: "", lastDay: "", problem: "it's broken" };
    renderTrends("/trends?of=s", { trends: async () => ({ keptDays, trends: [...trends, never] }), course: async () => ({ period: { days: [], lines: [] }, changes: [] }) });
    await screen.findByText("It was never counted, for the reason above.");
    expect(screen.queryByText(/hasn't been yet/)).toBeNull();
  });

  test("stopping deletes its numbers, and says so first", async () => {
    const user = userEvent.setup();
    renderTrends();
    await user.click(await screen.findByRole("button", { name: "Stop tracking Remote desktops" }));
    expect(screen.getByText(/^Its numbers are deleted for good\.$/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Stop tracking it" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Tracked searches" })).toBeNull());
  });
});

test("a new installation says when there will be something", async () => {
  const user = userEvent.setup();
  const sample = createSampleTrends({ empty: true });
  renderTrends("/trends", {
    ...sample,
    trends: async () => ({ keptDays: 400, trends: [...(await sample.trends()).trends, { id: "s", name: "Mine", search: { id: "s", name: "Mine" }, filters: [], firstDay: "", lastDay: "" }] }),
  });
  await screen.findByRole("heading", { name: "Nothing has been counted yet" });
  expect(screen.getByText(/The first point appears/)).toBeTruthy();
  // Somebody can change their mind before the first count.
  expect(screen.getByText("Not counted yet")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Stop tracking Mine" }));
  expect(screen.getByRole("button", { name: "Stop tracking it" })).toBeTruthy();
});

test("a search is broken down by anything that has values to count", async () => {
  const user = userEvent.setup();
  renderTrends();
  await user.click(await screen.findByRole("button", { name: "Track a search" }));
  await user.click(await screen.findByText("More to break it down by"));
  const others = within(screen.getByRole("group", { name: "Other filters" })).getAllByRole("checkbox").map((c) => (c as HTMLInputElement).value);
  const filters = await createSampleApi().filters();
  expect(others).toContain("device.type");
  expect(others.toSorted()).toEqual(filters.filter((f) => f.facet && f.type !== "time" && !["site", "vendor", "port", "product", "tag", "os", "vlan"].includes(f.name)).map((f) => f.name).toSorted());
});

describe("a small chart", () => {
  const trend = { id: "s 1", name: "Mine <b>", search: { id: "s 1", name: "Mine <b>" }, filters: [], firstDay: days[0]!.day, lastDay: last };
  const spark = (ask: TrendsApi["course"]) => renderApp([page("/", () => <TrendsApiProvider value={{ ...createSampleTrends(), course: ask }}><Spark trend={trend} /></TrendsApiProvider>)]);

  test("shows a month, says what it shows, and leads to the whole one", async () => {
    const ask = vi.fn<TrendsApi["course"]>(async () => course([4, undefined, 6, 7]));
    spark(ask);
    const link = await screen.findByRole("link", { name: /^30 days, up to 7: Mine <b>, 7 on .*, so far, between 4 and 7, 5 on average$/ });
    expect(link.getAttribute("href")).toBe("/trends?of=s+1");
    expect(link.textContent).toBe("30 days, up to 7");
    expect(ask.mock.calls[0]![0]).toEqual({ trendId: "s 1", filter: "", period: { from: addDays(last, -29), until: last } });
  });

  test.each([
    ["there's nothing to show", async () => ({ period: { days, lines: [] }, changes: [] })],
    ["it can't be loaded", () => Promise.reject(new ConnectError("no", Code.PermissionDenied))],
  ])("goes away if %s", async (_, answer: TrendsApi["course"]) => {
    let go = () => {};
    const asked = new Promise<void>((resolve) => (go = resolve));
    spark(async (...args) => {
      await asked;
      return answer(...args);
    });
    await screen.findByRole("link", { name: "30 days, up to …: Mine <b>" });
    go();
    await waitFor(() => expect(screen.queryByRole("link", { name: /^30 days/ })).toBeNull());
  });
});

test("a course that nobody has counted says so", () => {
  expect(summary({ value: "", label: "", query: "", devices: [undefined] }, days.slice(0, 1))).toBe("nobody has counted");
});

test("a filter that was added later wasn't counted before that, and nobody is to blame", async () => {
  const some = days.map((d, i) => ({ ...d, counted: i < 2 ? undefined : new Date() }));
  const { period } = course([undefined, undefined, 6, 7]);
  renderTrends("/trends?of=saved_remote&by=site", { course: async () => ({ period: { ...period, days: some }, changes: [] }) });
  const chart = await screen.findByRole("figure");
  pointAt(chart, 0);
  expect(chart.querySelector(".trend__when")!.textContent).toMatch(/: not counted yet$/);
  expect(screen.queryByText(/nobody counted/)).toBeNull();
  // Without a filter, there was somebody to count, and nobody did.
  expect(startOf({ period: { ...period, days: some }, changes: [] }, days[0]!.day, "")).toBe(days[0]!.day);
  expect(startOf({ period: { ...period, days: some }, changes: [] }, days[0]!.day, "site")).toBe(days[2]!.day);
});

test("numbers never stay up under another name, or under other days", async () => {
  const user = userEvent.setup();
  const sample = createSampleTrends();
  let hold = false;
  const wait = <T,>(answer: () => Promise<T>): Promise<T> => (hold ? new Promise<T>(() => {}) : answer());
  renderTrends("/trends", { course: (request) => wait(() => sample.course(request)), compare: (from, until) => wait(() => sample.compare(from, until)) });
  await screen.findByRole("figure", { name: /^Seen that day: / });
  await screen.findByRole("table", { name: "What changed" });
  hold = true;
  fireEvent.change(screen.getByLabelText("From the end of"), { target: { value: addDays(last, -20) } });
  await screen.findByText("Comparing the days…");
  expect(screen.queryByRole("table", { name: "What changed" })).toBeNull();
  // Another time of the same trend has its own dates, so that may stay.
  await user.click(screen.getByRole("button", { name: "90 days" }));
  expect(screen.getByRole("figure", { name: /^Seen that day: / }).closest("[aria-busy='true']")).not.toBeNull();
  await user.selectOptions(screen.getByLabelText("What"), "Devices by open port");
  await screen.findByText("Loading the numbers…");
  expect(screen.queryByRole("figure")).toBeNull();
});

test("types of devices go by the names that people have for them", async () => {
  renderTrends("/trends?of=type");
  expect(await screen.findByRole("figure", { name: /^camera: / })).toBeTruthy();
  // On some days, there's also one in the list of what changed.
  const chart = screen.getByRole("figure", { name: /^computer: / });
  expect(within(chart).getByRole("link", { name: "computer" }).getAttribute("href")).toBe("/?q=device.type%3A%22general+purpose%22");
  expect(screen.queryByText("webcam")).toBeNull();
});

test("a viewer sees what's tracked, and can't change it", async () => {
  renderTrends("/trends", {}, "viewer");
  await screen.findByRole("heading", { name: "Tracked searches" });
  expect(screen.queryByRole("button", { name: /^(Track|Stop tracking)/ })).toBeNull();
});

test("on a phone, what to know about the charts is folded, and beside them it isn't", async () => {
  const gap = { course: async () => course([4, undefined, 6, 7]) };
  renderTrends("/trends", gap);
  expect((await screen.findByText(/^A gap is a day/)).closest("details")).toBeNull();
  cleanup();
  vi.stubGlobal("matchMedia", vi.fn(() => ({ matches: true, addEventListener() {}, removeEventListener() {} })));
  renderTrends("/trends", gap);
  const fold = (await screen.findByText("How to read the charts")).closest("details")!;
  expect(fold.open).toBe(false);
  expect(within(fold).getByText(/^A gap is a day/)).toBeTruthy();
  vi.unstubAllGlobals();
});
