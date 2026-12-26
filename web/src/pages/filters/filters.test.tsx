import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { page, renderApp } from "../../test/render";
import { SearchApiProvider } from "../search/data/context";
import { createSampleApi } from "../search/data/sample";
import { parseQuery } from "../search/data/sample/parse";
import type { Filter, SearchApi } from "../search/data/types";
import "../search/testing";
import FiltersPage, { exampleOf, rules } from "./FiltersPage";

function renderFilters(overrides: Partial<SearchApi> = {}) {
  const api = { ...createSampleApi(), ...overrides };
  renderApp([page("/filters", () => <SearchApiProvider value={api}><FiltersPage /></SearchApiProvider>)], { at: "/filters" });
}

const group = (name: string) => screen.findByRole("region", { name });

test("has every filter, under what it's about", async () => {
  renderFilters();
  const all = await createSampleApi().filters();
  const names = async (title: string) => within(await group(title)).getAllByRole("listitem").map((li) => li.id);
  expect(await names("The device")).toEqual(all.filter((f) => f.subject === "device").map((f) => f.name));
  expect(await names("Its addresses")).toEqual(["ip", "net", "aspace"]);
  expect(await names("Its services")).toContain("mdns.service");
});

test("says what each filter looks for in one sentence", async () => {
  for (const { name, doc } of await createSampleApi().filters()) expect(`${name}: ${doc}`).not.toMatch(/\. |.{190}/);
});

test("switch ports and vulnerabilities have groups of their own", async () => {
  const [some] = await createSampleApi().filters();
  const filters: Filter[] = [
    { ...some!, name: "vlan", subject: "location" },
    { ...some!, name: "vuln.kev", subject: "vulnerability" },
  ];
  renderFilters({ filters: async () => filters });
  expect(within(await group("Where it's plugged in")).getByRole("heading", { name: /^vlan/ })).toBeTruthy();
  expect(within(await group("Its vulnerabilities")).getByRole("heading", { name: /^vuln\.kev/ })).toBeTruthy();
  expect(screen.queryByRole("region", { name: "The device" })).toBeNull();
});

test("says what a filter takes, and shows it in use", async () => {
  renderFilters();
  const row = within(await group("The device")).getByRole("heading", { name: /^first_seen/ }).closest("li")!;
  expect(row.textContent).toContain("Takes <, <=, > and >= too.");
  expect(within(row).getByRole("link").getAttribute("href")).toBe("/?q=first_seen%3A%3C7d");
  const status = within(await group("The device")).getByRole("heading", { name: "status" }).closest("li")!;
  expect(status.textContent).toContain("Takes active, stale, or provisional.");
});

test("finds a filter by its name, its other names, or what it's about", async () => {
  const user = userEvent.setup();
  renderFilters();
  const find = await screen.findByLabelText("Find a filter");
  const found = () => screen.queryAllByRole("heading", { level: 3 }).map((h) => h.querySelector("code")?.textContent);
  await user.type(find, "port:");
  await waitFor(() => expect(found()).toContain("port"));
  await user.clear(find);
  await user.type(find, "domain hostname");
  await waitFor(() => expect(found()).toEqual(["hostname"]));
  await user.clear(find);
  await user.type(find, "zeppelin");
  await screen.findByRole("heading", { name: "No filter is about that" });
});

test("every example is a query without mistakes", async () => {
  const examples = [...rules.map((r) => r.query), ...(await createSampleApi().filters()).map(exampleOf)];
  for (const query of examples) expect([query, parseQuery(query).parsed.errors]).toEqual([query, []]);
});
