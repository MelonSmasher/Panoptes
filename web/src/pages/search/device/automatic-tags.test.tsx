import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import type { AutomaticTag } from "../data/types";
import { renderSearch } from "../testing";

const sample = createSampleApi();
const scope = (await sample.search({ query: "tag:instrument", page: 1, pageSize: 1, facets: [] })).hits[0]!.id;
const page = `/device/${scope}`;
const tags = () => screen.findByRole("list", { name: "Tags that it gets by itself" });

/** The device with these tags. */
const having = (...automaticTags: Partial<AutomaticTag>[]) => ({
  device: async (id: string) => ({ ...(await sample.device(id)), ruleTags: ["database", "Instrument"], automaticTags: automaticTags.map((a) => ({ tag: "instrument", ruleId: "r1", query: "port:5025", since: new Date(), declined: false, missed: 0, ...a })) }),
});

test("says which search a tag is from, and doesn't have it twice", async () => {
  renderSearch(page, having({}));
  const list = await tags();
  expect(list.textContent).toContain("instrument because port:5025 finds it");
  expect(within(list).getByRole("link", { name: "port:5025" }).getAttribute("href")).toBe("/?q=port%3A5025");
  expect([...screen.getByRole("list", { name: "Tags by Panoptes" }).children].map((li) => li.textContent)).toEqual(["database"]);
});

test("somebody can say that it doesn't fit, and take that back", async () => {
  const user = userEvent.setup();
  renderSearch(page);
  await user.click(within(await tags()).getByRole("button", { name: "Take it off: instrument" }));
  expect(await screen.findByText("This search won't give it the tag instrument again.")).toBeTruthy();
  await waitFor(async () => expect((await tags()).textContent).toContain("port:5025 doesn't give it the tag instrument, because somebody said so"));
  await user.click(within(await tags()).getByRole("button", { name: "Allow it again: instrument" }));
  expect(await screen.findByText(/^It gets the tag instrument again within a few minutes/)).toBeTruthy();
});

test("if that fails, it says why, and nothing changes", async () => {
  const user = userEvent.setup();
  const declineTag = vi.fn(async () => { throw new ConnectError("there's no such automatic tag", Code.NotFound); });
  renderSearch(page, { ...having({}), declineTag });
  await user.click(within(await tags()).getByRole("button", { name: /^Take it off/ }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/no such automatic tag/i);
  expect(declineTag).toHaveBeenCalledWith("r1", scope, true);
  expect((await tags()).textContent).toContain("because port:5025 finds it");
});

test("whoever may not change anything only reads it, and hostile text is only text", async () => {
  renderSearch(page, having({ tag: "<img src=x>\u202e", query: "<b>x</b>" }), fakeAuth({ signedIn: { username: "kit", role: "viewer" } }));
  const list = await tags();
  expect(within(list).queryByRole("button")).toBeNull();
  expect(list.querySelector("img, b")).toBeNull();
  expect(list.textContent).not.toContain("\u202e");
});

test("during the week in which the search doesn't find it, it says so", async () => {
  const hour = 3_600_000;
  for (const [missed, says] of [
    [hour / 2, "because port:5025 found it. It hasn't for 1 hour, and after 7 days the tag goes"],
    [30 * hour, "It hasn't for 30 hours,"],
    [80 * hour, "It hasn't for 3 days,"],
    [7 * 24 * hour, "until it's clear whether port:5025 finds it"],
  ] as const) {
    renderSearch(page, having({ missed }));
    expect((await tags()).textContent).toContain(says);
    cleanup();
  }
});

test("if somebody gave it the same tag, it says that too", async () => {
  const device = await sample.device(scope);
  renderSearch(page, { device: async () => ({ ...device, edits: { ...device.edits, tags: ["Instrument"] } }) });
  expect((await tags()).textContent).toContain("because port:5025 finds it, and somebody gave it the tag too");
});
