import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import { renderSearch, resultsFor } from "../testing";

const found = (name: RegExp | string) => screen.findByRole("heading", { level: 1, name });

test("a search says how many visitors aren't among what it found, and shows them", async () => {
  const user = userEvent.setup();
  const { location } = renderSearch(resultsFor("switch:sw-office switch.port:Gi1/0/24"));
  await found(/^2 devices on sw-office/);
  expect((await screen.findByText(/visitors aren't among them/)).textContent).toContain("12 visitors aren't among them. Show visitors too");
  await user.click(screen.getByRole("link", { name: "Show visitors too" }));
  await found(/^14 devices/);
  expect(location()).toBe("/?q=switch%3Asw-office+switch.port%3AGi1%2F0%2F24+visitor%3Atrue%2Cfalse");
  expect(screen.queryByText(/among them\. Show/)).toBeNull();
});

test("the visitor count has its own line apart from the age limit", async () => {
  renderSearch(resultsFor(""));
  const visitors = await screen.findByText(/visitors aren't among them/);
  expect(visitors.textContent).not.toContain("Include older devices");
  expect(visitors.contains(screen.getByRole("link", { name: "Show visitors too" }))).toBe(true);
});

test("if only visitors match, it says that rather than that nobody does", async () => {
  const user = userEvent.setup();
  renderSearch(resultsFor("name:pixel"));
  await screen.findByRole("heading", { name: "Only visitors match" });
  await user.click(screen.getByRole("link", { name: "Show visitors too" }));
  await found(/^[1-9]\d* devices match$/);
});

test("a search that leaves no visitor out says nothing", async () => {
  renderSearch(resultsFor("vendor:corvid"));
  await found(/^\d+ devices/);
  await new Promise((done) => setTimeout(done, 100));
  expect(screen.queryByText(/visitor/)).toBeNull();
});

test.each(["ip:203.0.113.81", "visitor:true", "visitor:false name:tank"])("%s can't have left any out, so nobody counts them", async (query) => {
  const asked: string[] = [];
  const sample = createSampleApi();
  renderSearch(resultsFor(query), { count: async (request) => (asked.push(request.query), sample.count(request)) });
  await found(/^\d+ /);
  await new Promise((done) => setTimeout(done, 100));
  expect(asked.filter((q) => q.endsWith("visitor:true,false"))).toEqual([]);
});
