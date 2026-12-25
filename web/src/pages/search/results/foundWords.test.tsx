import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import { parseQuery } from "../data/sample/parse";
import { renderSearch, resultsFor } from "../testing";
import type { Hit } from "../data/types";
import { foundInLine, inNames } from "./FoundWords";

afterEach(() => sessionStorage.clear());

const ways = () => screen.findByText(/last seen$|^Last seen/i);

test("a word finds what's called like that before what only says it", async () => {
  renderSearch(resultsFor("tank"));
  expect((await screen.findByText(/^Names first/)).textContent).toBe("Names first, then last seen");
  expect(screen.getAllByRole("article")[0]!.querySelector("h2")!.textContent).toBe("tank");
});

test("without a word, the last seen are first", async () => {
  renderSearch(resultsFor("port:631"));
  expect((await ways()).textContent).toContain("Last seen first");
});

test("a card says where the word is if nothing else on it shows that", async () => {
  renderSearch(resultsFor("shelf"));
  const card = await screen.findByRole("article");
  expect(within(card).getByRole("heading", { level: 2 }).textContent).toContain("gw-office");
  const said = within(card).getByText(/Its notes say/);
  expect(said.textContent).toContain("in the server room, top shelf.");
  expect(said.querySelector("mark")!.textContent).toBe("shelf");
});

test("so does a line, in place of what the device is", async () => {
  sessionStorage.setItem("panoptes.results-view", "lines");
  renderSearch(resultsFor("shelf"));
  const line = (await screen.findByRole("link", { name: "gw-office" })).closest("li")!;
  const said = line.querySelector(".row__what")!;
  // The start is cut off and not the word. The title has all of it.
  expect(said.textContent).toBe("Notes …om, top shelf.");
  expect(said.querySelector("mark")!.textContent).toBe("shelf");
  expect(said.getAttribute("title")).toMatch(/^Its notes say .*top shelf\.$/);
});

test("text from the network stays text there", async () => {
  const sample = createSampleApi();
  const found = await sample.search({ query: "shelf", page: 1, pageSize: 5, facets: [] });
  const search = async () => ({ ...found, hits: found.hits.map((h) => ({ ...h, found: [{ place: "name" as const, text: "<b>shelf</b>\u202e" }] })) });
  renderSearch(resultsFor("shelf"), { search });
  const said = await screen.findByText(/Also called/);
  expect(said.querySelector("b")).toBeNull();
  expect(said.textContent).toContain("<b>shelf</b>");
  expect(said.textContent).not.toContain("\u202e");
});

test("next to a filter on services, a word can be either, and the page says so", async () => {
  renderSearch(resultsFor("tank port:445"));
  const link = await screen.findByRole("link", { name: "Only look in names" });
  expect(link.closest("div")!.textContent).toContain("tank is what a device is called here, or what the service in question says.");
  expect(new URL(link.getAttribute("href")!, "http://x").searchParams.get("q")).toBe("name:tank port:445");
});

test("by itself it doesn't", async () => {
  renderSearch(resultsFor("tank"));
  await ways();
  expect(screen.queryByRole("link", { name: "Only look in names" })).toBeNull();
});

test.each([
  ["tank port:445", "name:tank port:445"],
  ['"living room" port:80', 'name:"living room" port:80'],
  ["port:22 (a OR b)", "port:22 (name:a OR name:b)"],
  // This one is only about the service, and an address was never a word.
  ["tank -ssh port:445", "name:tank -ssh port:445"],
  ["192.0.2.10 tank port:445", "192.0.2.10 name:tank port:445"],
  ["port:445", "port:445"],
])("in names only, %s is %s", (query, want) => {
  const { parsed } = parseQuery(query);
  expect(parsed.errors).toEqual([]);
  expect(inNames(query, parsed)).toBe(want);
  expect(parseQuery(want).parsed.errors).toEqual([]);
});

test.each([
  ["tank", ["tank is in its names, its notes, its tags, its MAC addresses, who made it or its model, or one of its services says it"]],
  ["-tank", ["tank is not in its names, its notes, its tags, its MAC addresses, who made it or its model, and none of its services says it"]],
  ["tank port:445", ["tank is in its names, its notes, its tags, its MAC addresses, who made it or its model", "a service matches port:445", "the same service matches all of tank port:445"]],
])("the explanation of %s says where it's looked for", async (query, want) => {
  const user = userEvent.setup();
  renderSearch(resultsFor(query));
  await user.click(await screen.findByRole("button", { name: "Explain" }));
  const panel = screen.getByRole("region", { name: "What this query means" });
  await waitFor(() => expect(within(panel).getAllByRole("listitem").map((li) => li.textContent).filter((t) => !t!.includes("added unless"))).toEqual(want));
});

test("who made it is only said where the line doesn't show it", async () => {
  const fact = (value: string) => ({ value, several: [], probably: false });
  const found = [{ place: "maker" as const, text: "Synology" }];
  const said = (facts: Hit["facts"]) => foundInLine({ type: "storage-misc", facts, found } as unknown as Hit)?.text;
  expect(said({ maker: fact("Synology"), model: fact("DS920+") })).toBe("Made by Synology");
  expect(said({ maker: fact("Synology") })).toBeUndefined(); // "Synology storage"
});
