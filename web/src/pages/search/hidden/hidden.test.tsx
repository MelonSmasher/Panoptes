import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Hidden } from "../data/types";
import { renderSearch, resultsFor } from "../testing";
import { hiddenPath } from "./path";

const heading = (name: RegExp | string) => screen.findByRole("heading", { level: 1, name });
const names = () => screen.getAllByRole("listitem").map((li) => within(li).queryAllByRole("link")[0]?.textContent);

test("lists the devices that nobody has seen for long, by the day on which they were hidden", async () => {
  renderSearch("/hidden");
  await heading("4 hidden devices");
  const days = screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent);
  expect(days.length).toBeGreaterThan(2);
  expect(days[0]).toMatch(/^Since [A-Z][a-z]+ \d+$/);
  const [first] = screen.getAllByRole("listitem");
  expect(first!.textContent).toMatch(/^ws-gorse192\.0\.2\.171 in main00:00:5e:00:5.:..Corvid SystemsLast seen [A-Z][a-z]+ \d+$/);
  expect(screen.getByText(/^Nobody has seen them for 90 days/)).toBeTruthy();
  expect(within(first!).getByRole("link", { name: "192.0.2.171" }).getAttribute("href")).toBe("/address/192.0.2.171");
});

test("finds one by what's typed, and keeps that in the address", async () => {
  const user = userEvent.setup();
  const { location } = renderSearch("/hidden?page=1");
  await heading("4 hidden devices");
  await user.type(screen.getByRole("searchbox", { name: "Find one of them" }), "gorse");
  await heading("1 hidden device with “gorse”");
  expect(names()).toEqual(["ws-gorse"]);
  expect(location()).toBe("/hidden?q=gorse");
  await user.clear(screen.getByRole("searchbox", { name: "Find one of them" }));
  await heading("4 hidden devices");
});

test("says what to do when nothing fits, when there's nothing, and past the end", async () => {
  const page = (more: Partial<Hidden>) => ({ hidden: async () => ({ devices: [], total: 0, lastPage: 1, visitors: 0, ...more }) });
  renderSearch("/hidden?q=nobody");
  await screen.findByRole("heading", { name: "No hidden device matches" });
  expect(screen.getByRole("link", { name: "See all hidden devices" }).getAttribute("href")).toBe("/hidden");
  cleanup();
  renderSearch("/hidden", page({}));
  await screen.findByRole("heading", { name: "Nothing is hidden" });
  expect(screen.getByText("Every device that Panoptes knows is in the search.")).toBeTruthy();
  cleanup();
  renderSearch("/hidden", page({ visitors: 3 }));
  await screen.findByRole("heading", { name: "Only visitors are hidden" });
  expect(screen.getByText("Every other device that Panoptes knows is in the search.")).toBeTruthy();
  cleanup();
  renderSearch("/hidden?q=a&page=9", page({ total: 3 }));
  expect((await screen.findByRole("link", { name: "Back to the first page" })).getAttribute("href")).toBe("/hidden?q=a");
});

test("goes through the pages, and shows what a device calls itself as text", async () => {
  const [one] = (await createSampleApi().hidden({ search: "gorse", page: 1, pageSize: 1 })).devices;
  const asked: unknown[] = [];
  renderSearch("/hidden?q=a&page=2", { hidden: async (request) => (asked.push(request), { devices: [{ ...one!, name: "evil\u202egnp" }], total: 120, lastPage: 3, visitors: 0 }) });
  await heading("120 hidden devices with “a”");
  expect(asked).toEqual([{ search: "a", page: 2, pageSize: 50, visitors: false }]);
  expect(screen.getByRole("link", { name: "Next" }).getAttribute("href")).toBe("/hidden?q=a&page=3");
  expect(document.body.textContent).toContain("evil\\u202egnp");
});

test("a hidden device says so on its page", async () => {
  const [one] = (await createSampleApi().hidden({ search: "gorse", page: 1, pageSize: 1 })).devices;
  renderSearch(`/device/${one!.id}`);
  await heading("ws-gorse");
  expect(screen.getByText("Hidden, not seen for 3 months")).toBeTruthy();
  expect(screen.getByText("It's hidden.").closest("p")!.textContent).toMatch(/^It's hidden\. Lists and the search have left it out since [^.]+\. See all hidden devices$/);
});

test("and until when, if old devices are deleted by themselves", async () => {
  const sample = createSampleApi();
  const [one] = (await sample.hidden({ search: "gorse", page: 1, pageSize: 1 })).devices;
  renderSearch(`/device/${one!.id}`, { device: async (id, signal) => ({ ...(await sample.device(id, signal)), goes: new Date(2031, 2, 5) }) });
  await heading("ws-gorse");
  expect(screen.getByText("It's hidden.").closest("p")!.textContent).toContain("If nobody sees it by March 5, 2031, it can be deleted for good. See all hidden devices");
});

test("searches lead here, with what they were for", async () => {
  const user = userEvent.setup();
  const { location } = renderSearch(resultsFor("hostname:ws-gorse"));
  await user.click(await screen.findByRole("link", { name: "look through the hidden ones" }));
  await heading("1 hidden device with “ws-gorse”");
  expect(location()).toBe("/hidden?q=ws-gorse");
});

test("so do searches for older devices, which leave them out too", async () => {
  renderSearch(resultsFor("hostname:old-laptop-1 status:active,stale,provisional"));
  await waitFor(() => expect(screen.getByRole("link", { name: "Look through the hidden ones" }).getAttribute("href")).toBe("/hidden?q=old-laptop-1"));
});

test.each([
  ["", "/hidden"],
  ["iphone", "/hidden?q=iphone"],
  ["iPhone ·91:3f:a2", "/hidden?q=iPhone+%C2%B791%3A3f%3Aa2"],
  ["mac:00:00:5e:00:53:01", "/hidden?q=00%3A00%3A5e%3A00%3A53%3A01"],
  ["00:00:5e:00:53:01", "/hidden?q=00%3A00%3A5e%3A00%3A53%3A01"],
  ["ip:192.0.2.7 last_seen:>90d", "/hidden?q=192.0.2.7"],
  ["2001:db8::7", "/hidden?q=2001%3Adb8%3A%3A7"],
  // It knows none of these.
  ["port:22", "/hidden"],
  ["iphone vendor:apple", "/hidden"],
  ["-iphone", "/hidden"],
  ["ip:192.0.2.0/24", "/hidden"],
  ["host*", "/hidden"],
  ["a OR b", "/hidden"],
  ['"front desk"', "/hidden"],
])("%s leads to %s", (query, path) => {
  expect(hiddenPath(query)).toBe(path);
});

test("visitors are by themselves, because so many of them are hidden every day", async () => {
  const user = userEvent.setup();
  const { location } = renderSearch("/hidden");
  await heading("4 hidden devices");
  expect(screen.getByText(/11 visitors are hidden too/)).toBeTruthy();
  await user.click(screen.getByRole("link", { name: "Show those" }));
  await heading("11 hidden visitors");
  expect(location()).toBe("/hidden?visitors=yes");
  await user.type(screen.getByRole("searchbox", { name: "Find one of them" }), "galaxy");
  await heading("1 hidden visitor with “galaxy”");
  expect(location()).toBe("/hidden?visitors=yes&q=galaxy");
  await user.click(screen.getByRole("link", { name: "Show the other hidden devices" }));
  await screen.findByRole("heading", { name: "No hidden device matches" });
  expect(screen.getByText(/A visitor is hidden too/)).toBeTruthy();
});
