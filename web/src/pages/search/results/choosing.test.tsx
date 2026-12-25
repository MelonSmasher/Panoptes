import { Code, ConnectError } from "@connectrpc/connect";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import type { LeftAlone, ManyApi, ManyDone } from "../data/many";
import type { Hit, SearchApi, SearchResult } from "../data/types";
import { renderSearch, resultsFor } from "../testing";
import { doneWords, leftWords } from "./useChoosing";

const sample = createSampleApi();
const found = await sample.search({ query: "hostname:tank", page: 1, pageSize: 5, facets: [] });
const [tank] = found.hits as [Hit];

/** A search that finds this many devices, 3 on each page. */
const many = (devices: number, overrides: Partial<ManyApi> = {}): Partial<SearchApi> => ({
  search: async ({ page }): Promise<SearchResult> => ({ ...found, devices, lastPage: 2, hits: [0, 1, 2].map((i) => ({ ...tank, id: `d${page}${i}`, name: `device-${page}${i}` })) }),
  ...overrides,
});
const nobody = { total: 0, devices: [] };
const bar = () => screen.getByRole("region", { name: "What's chosen" });
const press = (user: ReturnType<typeof userEvent.setup>, name: string | RegExp) => user.click(screen.getByRole("button", { name }));

afterEach(() => sessionStorage.clear());

describe.each(["full", "lines"])("shown as %s", (view) => {
  test("some are chosen, over two pages, and get a tag", async () => {
    sessionStorage.setItem("panoptes.results-view", view);
    const user = userEvent.setup();
    const changeMany = vi.fn(async () => ({ batch: "b1", changed: 2, unchanged: 1, left: { total: 1, devices: [{ device: { id: "d20", name: "device-20" }, why: "hidden" as const }] } }));
    const undoMany = vi.fn(async () => ({ changed: 1, left: { total: 1, devices: [{ device: { id: "d10", name: "device-10" }, why: "changed" as const }] } }));
    renderSearch(resultsFor("port:22"), many(6, { changeMany, undoMany }));
    expect(await screen.findByRole("button", { name: "Choose" })).toBeTruthy();
    expect(screen.queryByRole("checkbox")).toBeNull();
    await press(user, "Choose");
    expect(within(bar()).getByRole("button", { name: "Add a tag" })).toHaveProperty("disabled", true);
    await user.click(screen.getByRole("checkbox", { name: "Choose device-10" }));
    await user.click(screen.getByRole("checkbox", { name: "Choose device-11" }));
    await user.click(screen.getByRole("checkbox", { name: "Choose device-12" }));
    await user.click(screen.getByRole("checkbox", { name: "Choose device-12" }));
    await user.click(screen.getByRole("link", { name: "Next" }));
    await user.click(await screen.findByRole("checkbox", { name: "Choose device-20" }));
    expect(within(bar()).getByRole("status").textContent).toBe("3 chosen, 2 outside this page");
    await press(user, "Add a tag");
    await user.type(screen.getByLabelText("Tag to add"), " voip {Enter}");
    expect(changeMany).toHaveBeenCalledWith(["d10", "d11", "d20"], { addTag: "voip" });
    await waitFor(() => expect(bar().textContent).toContain("2 devices have the tag voip now."));
    expect(bar().textContent).toContain("1 had it already.1 is hidden, so it stays as it is: device-20.");
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(document.activeElement).toBe(bar());
    await press(user, "Undo");
    expect(undoMany).toHaveBeenCalledWith("b1");
    await waitFor(() => expect(bar().textContent).toContain("1 device is as before.1 was changed again since, so it stays as it is: device-10."));
    expect(screen.queryByRole("button", { name: "Undo" })).toBeNull();
    await press(user, "Close");
    expect(screen.queryByRole("region", { name: "What's chosen" })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Choose" }));
  });
});

test("first all on the page, and then exactly those that the search finds", async () => {
  const user = userEvent.setup();
  const ids = Array.from({ length: 312 }, (_, i) => `x${i}`);
  const changeMany = vi.fn(async () => ({ batch: "b1", changed: 312, unchanged: 0, left: nobody }));
  const query = vi.fn(async () => ["d10", "d11", "d12", ...ids.slice(3)]);
  renderSearch(resultsFor("port:22"), many(312, { found: query, changeMany }));
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  await press(user, "All 3 on this page");
  expect(bar().textContent).toContain("3 chosen");
  await press(user, "All 312 that the search finds");
  await waitFor(() => expect(bar().textContent).toContain("312 chosen"));
  expect(query).toHaveBeenCalledWith("port:22");
  expect(within(bar()).getByRole("status").textContent).toBe("312 chosen, 309 outside this page");
  expect(within(bar()).queryByRole("button", { name: /^All/ })).toBeNull();
  // Without one of them, it isn't all any more.
  await user.click(screen.getByRole("checkbox", { name: "Choose device-10" }));
  await user.click(screen.getByRole("checkbox", { name: "Choose device-10" }));
  expect(within(bar()).getByRole("button", { name: "All 312 that the search finds" })).toBeTruthy();
  await press(user, "312 belong here");
  expect(changeMany).toHaveBeenCalledWith(["d11", "d12", ...ids.slice(3), "d10"], { known: true });
  await waitFor(() => expect(bar().textContent).toContain("312 devices belong here now."));
});

test("more than a thousand can't be changed at once, and the bar says so before anybody tries", async () => {
  const user = userEvent.setup();
  renderSearch(resultsFor("port:22"), many(3120));
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  await press(user, "All 3 on this page");
  expect(bar().textContent).toContain("The search finds 3,120. Up to 1,000 can be changed at once.");
});

test("nobody can choose more than that, page by page either", async () => {
  const user = userEvent.setup();
  renderSearch(resultsFor("port:22"), many(1000, { found: async () => Array.from({ length: 999 }, (_, i) => `x${i}`) }));
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  await press(user, "All 3 on this page");
  await press(user, "All 1,000 that the search finds");
  await waitFor(() => expect(bar().textContent).toContain("999 chosen"));
  expect(bar().textContent).toContain("Up to 1,000 can be changed at once");
  await user.click(screen.getByRole("checkbox", { name: "Choose device-10" }));
  expect(screen.getByRole("checkbox", { name: "Choose device-11" })).toHaveProperty("disabled", true);
  expect(screen.getByRole("checkbox", { name: "Choose device-10" })).toHaveProperty("disabled", false);
  await press(user, "Clear");
  expect(within(bar()).getByRole("status").textContent).toBe("0 chosen");
});

describe("an answer that comes late", () => {
  /** Something that's answered when the test says so. */
  function later<T>() {
    let answer: (value: T) => void = () => {};
    const promise = new Promise<T>((resolve) => { answer = resolve; });
    return { promise, answer: async (value: T) => act(async () => { answer(value); await promise; }) };
  }

  test("chooses nothing after somebody has stopped, or begun again", async () => {
    const user = userEvent.setup();
    const all = later<string[]>();
    renderSearch(resultsFor("port:22"), many(312, { found: () => all.promise }));
    await user.click(await screen.findByRole("button", { name: "Choose" }));
    await press(user, "All 3 on this page");
    await press(user, "All 312 that the search finds");
    await press(user, "Cancel");
    await press(user, "Choose");
    await user.click(screen.getByRole("checkbox", { name: "Choose device-11" }));
    await all.answer(["x1", "x2"]);
    expect(within(bar()).getByRole("status").textContent).toBe("1 chosen");
    expect(within(bar()).getByRole("button", { name: "Belongs here" })).toHaveProperty("disabled", false);
  });

  test("chooses nothing in another search", async () => {
    const user = userEvent.setup();
    const all = later<string[]>();
    const app = renderSearch(resultsFor("port:22"), many(312, { found: () => all.promise }));
    await user.click(await screen.findByRole("button", { name: "Choose" }));
    await press(user, "All 3 on this page");
    await press(user, "All 312 that the search finds");
    await app.go(resultsFor("port:80"));
    await all.answer(["x1", "x2"]);
    expect(screen.queryByRole("region", { name: "What's chosen" })).toBeNull();
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  test("doesn't tick a box again that somebody has unticked", async () => {
    const user = userEvent.setup();
    const all = later<string[]>();
    renderSearch(resultsFor("port:22"), many(312, { found: () => all.promise }));
    await user.click(await screen.findByRole("button", { name: "Choose" }));
    await press(user, "All 3 on this page");
    await press(user, "All 312 that the search finds");
    await user.click(screen.getByRole("checkbox", { name: "Choose device-11" }));
    // That ends it, so nobody has to wait for it either.
    expect(within(bar()).getByRole("button", { name: "Belongs here" })).toHaveProperty("disabled", false);
    await all.answer(["d10", "d11", "d12", "x1"]);
    expect(within(bar()).getByRole("status").textContent).toBe("2 chosen");
    expect(screen.getByRole("checkbox", { name: "Choose device-11" })).toHaveProperty("checked", false);
  });

  test("doesn't take the place of what was done after it", async () => {
    const user = userEvent.setup();
    const [first, second] = [later<ManyDone>(), later<ManyDone>()];
    const search = vi.fn(many(3).search!);
    const changeMany = vi.fn(() => (changeMany.mock.calls.length === 1 ? first : second).promise);
    renderSearch(resultsFor("port:22"), { ...many(3, { changeMany }), search });
    for (const name of ["Belongs here", "Doesn't belong here"]) {
      await user.click(await screen.findByRole("button", { name: "Choose" }));
      await press(user, "All 3 on this page");
      await press(user, name);
      await press(user, "Cancel");
    }
    await second.answer({ batch: "b2", changed: 2, unchanged: 0, left: nobody });
    expect(bar().textContent).toContain("2 devices don't belong here now.");
    const before = search.mock.calls.length;
    await first.answer({ batch: "b1", changed: 3, unchanged: 0, left: nobody });
    expect(bar().textContent).toContain("2 devices don't belong here now.");
    // What it did is on the page all the same.
    await waitFor(() => expect(search.mock.calls.length).toBeGreaterThan(before));
  });

  test("about a change leaves what's chosen since, and can still be undone", async () => {
    const user = userEvent.setup();
    const change = later<ManyDone>();
    renderSearch(resultsFor("port:22"), many(3, { changeMany: () => change.promise }));
    await user.click(await screen.findByRole("button", { name: "Choose" }));
    await press(user, "All 3 on this page");
    await press(user, "Belongs here");
    await press(user, "Cancel");
    await press(user, "Choose");
    await user.click(screen.getByRole("checkbox", { name: "Choose device-11" }));
    await change.answer({ batch: "b1", changed: 3, unchanged: 0, left: nobody });
    expect(within(bar()).getByRole("status").textContent).toBe("1 chosen");
    await press(user, "Cancel");
    expect(bar().textContent).toContain("3 devices belong here now.");
    expect(within(bar()).getByRole("button", { name: "Undo" })).toBeTruthy();
  });
});

test("what was done can be undone after another search, and after a look at a device", async () => {
  const user = userEvent.setup();
  const undoMany = vi.fn(async () => ({ changed: 3, left: nobody }));
  const app = renderSearch(resultsFor("port:22"), many(3, { changeMany: async () => ({ batch: "b1", changed: 3, unchanged: 0, left: nobody }), undoMany }));
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  await press(user, "All 3 on this page");
  await press(user, "Belongs here");
  await waitFor(() => expect(bar().textContent).toContain("3 devices belong here now."));
  expect(bar().textContent).toContain("for a minute");
  await app.go(resultsFor("port:80"));
  await waitFor(() => expect(bar().textContent).toContain("3 devices belong here now."));
  await app.go("/device/dev_02");
  await screen.findByRole("heading", { level: 1 });
  await app.go(resultsFor("port:80"));
  await user.click(await screen.findByRole("button", { name: "Undo" }));
  expect(undoMany).toHaveBeenCalledWith("b1");
});

test("if it fails, nothing that was chosen or typed is lost", async () => {
  const user = userEvent.setup();
  renderSearch(resultsFor("port:22"), many(3, { changeMany: async () => { throw new ConnectError("nothing was changed: tank has 100 tags already, and that's the most", Code.FailedPrecondition); } }));
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  await press(user, "All 3 on this page");
  await press(user, "Take a tag off");
  await user.type(screen.getByLabelText("Tag to take off"), "voip{Enter}");
  expect((await within(bar()).findByRole("alert")).textContent).toContain("tank has 100 tags already");
  expect(screen.getByLabelText("Tag to take off")).toHaveProperty("value", "voip");
  expect(bar().textContent).toContain("3 chosen");
});

test("Back returns to the action that opened the tag field, even under More", async () => {
  const user = userEvent.setup();
  renderSearch(resultsFor("port:22"), many(3));
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  await press(user, "All 3 on this page");
  await press(user, "More");
  await press(user, "Take a tag off");
  await press(user, "Back");
  expect(document.activeElement).toBe(within(bar()).getByRole("button", { name: "Take a tag off" }));
  expect(within(bar()).getByRole("button", { name: "Less" }).getAttribute("aria-expanded")).toBe("true");
});

test("Escape leaves the field first, and then choosing", async () => {
  const user = userEvent.setup();
  renderSearch(resultsFor("port:22"), many(3));
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  await user.click(screen.getByRole("checkbox", { name: "Choose device-10" }));
  await press(user, "Add a tag");
  await user.keyboard("{Escape}");
  expect(screen.queryByLabelText("Tag to add")).toBeNull();
  expect(document.activeElement).toBe(within(bar()).getByRole("button", { name: "Add a tag" }));
  expect(bar().textContent).toContain("1 chosen");
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Choose" }));
});

test("everybody can use it, and a tag that's an attack is only text", async () => {
  const user = userEvent.setup();
  const evil = "<img src=x onerror=alert(1)>\u202egpj";
  renderSearch(resultsFor("port:22"), { ...many(3), search: async () => ({ ...found, devices: 3, hits: [{ ...tank, name: evil, tags: [evil] }] }), changeMany: async () => ({ batch: "b1", changed: 1, unchanged: 0, left: nobody }) });
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  const check = async () => expect((await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } })).violations.map((v) => v.id)).toEqual([]);
  await check();
  await user.click(screen.getByRole("checkbox"));
  await press(user, "Add a tag");
  await check();
  await user.type(screen.getByLabelText("Tag to add"), `${evil}{Enter}`);
  await waitFor(() => expect(bar().textContent).toContain("1 device has the tag <img src=x onerror=alert(1)>"));
  expect(bar().textContent).not.toContain("\u202e");
  expect(bar().querySelector("img")).toBeNull();
  await check();
});

test("whoever may not change anything can't choose", async () => {
  renderSearch(resultsFor("port:22"), many(3), fakeAuth({ signedIn: { username: "kit", role: "viewer" } }));
  await screen.findAllByText("device-10");
  expect(screen.queryByRole("button", { name: "Choose" })).toBeNull();
});

test("the made-up devices really change, and change back", async () => {
  const api = createSampleApi();
  const ids = await api.found("hostname:tank");
  const { batch } = await api.changeMany(ids, { addTag: "voip" });
  expect(await api.found("tag:voip hostname:tank")).toEqual(ids);
  await api.undoMany(batch);
  expect(await api.found("tag:voip hostname:tank")).toEqual([]);
});

test("it says what has changed and what hasn't", () => {
  expect(doneWords({ addTag: "a" }, 1, 0)).toEqual(["1 device has the tag a now."]);
  expect(doneWords({ removeTag: "a" }, 1200, 2)).toEqual(["1,200 devices don't have the tag a any more.", "2 didn't have it."]);
  expect(doneWords({ known: false }, 2, 1)).toEqual(["2 devices don't belong here now.", "1 didn't before either."]);
  expect(doneWords({ known: true }, 0, 4)).toEqual(["Nothing is different: all of them were like that already."]);
  expect(doneWords({ known: true }, 0, 0, 2)).toEqual(["Nothing was changed."]);
  expect(doneWords({ known: true }, 0, 1, 2)).toEqual(["Nothing was changed.", "1 was like that already."]);
  const one = (name: string, why: LeftAlone["devices"][number]["why"]) => ({ device: { id: "x", name }, why });
  expect(leftWords({ total: 30, devices: [one("", "gone"), one("", "gone"), one("tank", "merged")] })).toEqual([
    "2 aren't there any more.", "1 was merged or split since, so it stays as it is: tank.", "27 more were left out.",
  ]);
  expect(leftWords({ total: 5, devices: ["a", "b", "c", "d", "e"].map((name) => one(name, "again")) })).toEqual([
    "5 stay as they are, because somebody has said the same of them again since: a, b, c and 2 more.",
  ]);
});

test("administrators can say whose they all are, leave that to the sign-ins, and take it back", async () => {
  const user = userEvent.setup();
  const changeMany = vi.fn(async (): Promise<ManyDone> => ({ batch: "b1", changed: 2, unchanged: 1, left: nobody }));
  const undoMany = vi.fn(async () => ({ changed: 2, left: nobody }));
  renderSearch("/?q=tank", many(3, { changeMany, undoMany }));
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  await press(user, "All 3 on this page");
  await press(user, "Personal");
  expect(changeMany).toHaveBeenCalledWith(["d10", "d11", "d12"], { whose: "personal" });
  await screen.findByText("2 devices are personal now.");
  expect(bar().textContent).toContain("1 were said to be already.");
  await press(user, "Undo");
  expect(undoMany).toHaveBeenCalledWith("b1");
  await screen.findByText("2 devices are as before.");
  await press(user, "Close");
  await press(user, "Choose");
  await press(user, "All 3 on this page");
  await press(user, "Leave whose it is to the sign-ins");
  expect(changeMany).toHaveBeenLastCalledWith(["d10", "d11", "d12"], { whose: "unknown" });
  await screen.findByText("Whose 2 devices are is up to the sign-ins again.");
});

test("nobody else is offered that", async () => {
  const user = userEvent.setup();
  renderSearch("/?q=tank", many(3), fakeAuth({ signedIn: { role: "member" } }));
  await user.click(await screen.findByRole("button", { name: "Choose" }));
  expect(screen.queryByRole("button", { name: "Personal" })).toBeNull();
});
