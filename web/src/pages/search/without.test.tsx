// An installation can do without a search index. Then nothing asks for one, and nothing looks broken.

import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../test/render";
import type { Role } from "../../auth/auth";
import { createSampleApi } from "./data/sample";
import type { SearchApi } from "./data/types";
import { renderSearch, resultsFor } from "./testing";

const without = (role: Role = "admin") => fakeAuth({ signedIn: { role, searchOff: true } });

/** Whatever takes an index, as such a server answers it. */
function noIndex() {
  const refuse = vi.fn(async () => {
    throw new ConnectError("this installation has no search index", Code.Unavailable);
  });
  const calls: Partial<SearchApi> = { search: refuse, count: refuse, report: refuse, document: refuse };
  return { refuse, calls };
}
const noSearch = () => {
  expect(screen.queryByRole("search")).toBeNull();
  expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
};

test("the home page has the network, and says that there's no search", async () => {
  const { refuse, calls } = noIndex();
  renderSearch("/", calls, without());
  await screen.findByRole("heading", { level: 1, name: "Search is off here" });
  expect((await screen.findAllByRole("slider")).length).toBeGreaterThan(0);
  const look = await screen.findByRole("region", { name: "Needs a look" });
  await waitFor(() => expect(within(look).getAllByRole("listitem").length).toBeGreaterThan(0));
  // The log and the marks in the ranges say who can be affected, and the device whether it is. What takes a search is missing, and that's said.
  await waitFor(() => expect(look.textContent).toMatch(/2 devices.*likely affected by a vulnerability that's exploited elsewhere: gw-office and tank/));
  expect(look.textContent).toContain("Expired certificates only show up here with the search on.");
  noSearch();
  expect(refuse).not.toHaveBeenCalled();
});

test("pointing at an address doesn't ask the index who has it", async () => {
  const { refuse, calls } = noIndex();
  const user = userEvent.setup();
  renderSearch("/", calls, without());
  const [strip] = await screen.findAllByRole("slider");
  strip!.focus();
  for (let i = 0; i < 3; i++) {
    await user.keyboard("{ArrowRight}");
    await new Promise((later) => setTimeout(later, 200));
  }
  expect(strip!.getAttribute("aria-valuetext")).toMatch(/\d+\.\d+\.\d+\.\d+, \d+ ports? open/);
  expect(refuse).not.toHaveBeenCalled();
});

test("a new one leads through the first steps, and doesn't promise a search", async () => {
  const { refuse, calls } = noIndex();
  renderSearch("/", { ...calls, occupancy: async () => ({ ranges: [], more: 0, offline: [], unwatched: [] }) }, without());
  await screen.findByRole("heading", { level: 1, name: "Nothing to see yet" });
  expect(screen.getByRole("heading", { level: 2, name: /^Name the place/ })).toBeTruthy();
  noSearch();
  expect(refuse).not.toHaveBeenCalled();
});

test("somebody who can't change the settings hears that there are no devices yet, also if there's a range", async () => {
  const { ranges } = await createSampleApi().occupancy();
  const { calls } = noIndex();
  renderSearch("/", { ...calls, occupancy: async () => ({ ranges: [{ ...ranges[0]!, inUse: 0, gone: 0 }], more: 0, offline: [], unwatched: [] }) }, without("viewer"));
  await screen.findByRole("heading", { name: "No devices yet" });
  noSearch();
});

test.each([resultsFor("port:22"), "/report?q=&by=vendor", "/images?q="])("a link to %s says why there's nothing", async (at) => {
  const { refuse, calls } = noIndex();
  renderSearch(at, calls, without());
  await screen.findByRole("heading", { level: 1, name: "Search is off here" });
  expect(screen.getByRole("main").textContent).toContain("setup.sh --search turns it on.");
  const works = screen.getByRole("list", { name: "What works without it" });
  expect(within(works).getAllByRole("link").map((a) => a.getAttribute("href"))).toEqual(["/map", "/trends", "/monitor/events", "/settings"]);
  noSearch();
  expect(refuse).not.toHaveBeenCalled();
});

test("a device has everything but its document", async () => {
  const { refuse, calls } = noIndex();
  renderSearch("/device/dev_02/raw", calls, without());
  await screen.findByRole("heading", { name: "Search is off here" });
  expect(screen.getByRole("heading", { level: 1 }).textContent).toContain("tank");
  noSearch();
  expect(refuse).not.toHaveBeenCalled();
});
