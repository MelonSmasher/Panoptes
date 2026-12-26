import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import { renderSearch } from "../testing";

const { hits } = await createSampleApi().search({ query: "ip:198.51.100.219", page: 1, pageSize: 1, facets: [] });
const at = `/device/${hits[0]!.id}`;
const bar = () => screen.findByRole("group", { name: "It's new" });

test("a new device's page says so, and one press says that it belongs here", async () => {
  const user = userEvent.setup();
  renderSearch(at);
  const said = await bar();
  expect(said.textContent).toMatch(/^New in 24 hours\. It was first seen (yesterday )?at \d+:\d\d [AP]M, and nobody has said that it belongs here\./);
  await user.click(within(said).getByRole("button", { name: "It belongs here" }));
  const done = await screen.findByText(/^It belongs here now/);
  await waitFor(() => expect(document.activeElement).toBe(done));
  expect(screen.queryByRole("group", { name: "It's new" })).toBeNull();
  // It's the same as in the notes, where it can be taken back.
  const known = screen.getByRole<HTMLInputElement>("checkbox", { name: "It belongs here" });
  expect(known.checked).toBe(true);
  await user.click(known);
  expect(await bar()).toBeTruthy();
});

test("it stays, and says why, if that wasn't saved", async () => {
  const user = userEvent.setup();
  renderSearch(at, { update: () => Promise.reject(new Error("no")) });
  await user.click(within(await bar()).getByRole("button"));
  expect(await within(await bar()).findByRole("alert")).toBeTruthy();
});

test("viewers see it, and can't say it", async () => {
  renderSearch(at, {}, fakeAuth({ signedIn: { role: "viewer" } }));
  expect(within(await bar()).queryByRole("button")).toBeNull();
});

test.each([["known", { edits: { name: "", tags: [], notes: "", known: true, type: "", maker: "", model: "", system: "", virtual: "", reverseProxy: "" } }], ["old", { isNew: false }], ["not ours", { notOurs: true }]])("nobody is asked about one that's %s", async (_, more) => {
  const device = await createSampleApi().device(hits[0]!.id);
  renderSearch(at, { device: async () => ({ ...device, ...more }) });
  await screen.findByRole("heading", { level: 1, name: "198.51.100.219" });
  expect(screen.queryByRole("group", { name: "It's new" })).toBeNull();
});
