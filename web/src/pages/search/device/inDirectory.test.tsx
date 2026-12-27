import { screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { renderSearch } from "../testing";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

test("a device's page says which computer it is in the directory, and how sure that is", async () => {
  renderSearch("/device/dev_15");
  const sure = (await screen.findByRole("heading", { name: "In Active Directory" })).closest("section")!;
  const facts = (section: HTMLElement) => [...section.querySelectorAll("dt")].map((dt) => [dt.textContent, dt.nextElementSibling!.textContent]);
  expect(facts(sure)).toEqual([["Computer", "WS-BIRCH in Office AD"], ["System", "Windows 11 24H2 (Windows 11 Pro)"], ["Last heard", "2 hours ago"]]);
});

test("by its name alone, both the computer and its system are only probable", async () => {
  renderSearch("/device/dev_1b");
  const maybe = (await screen.findByRole("heading", { name: "In Active Directory" })).closest("section")!;
  expect(maybe.textContent).toContain("Probably WS-MAPLE in Office AD");
  expect(maybe.textContent).toContain("Probably Windows 10 21H2 (Windows 10 Enterprise LTSC)");
});

test("a device that no directory has says nothing about it", async () => {
  renderSearch("/device/dev_02");
  await screen.findByRole("heading", { level: 1 });
  expect(screen.queryByRole("heading", { name: "In Active Directory" })).toBeNull();
});

test("nobody but administrators gets to see it", async () => {
  renderSearch("/device/dev_15", {}, fakeAuth({ signedIn: { role: "member" } }));
  await screen.findByRole("heading", { level: 1 });
  expect(screen.queryByRole("heading", { name: "In Active Directory" })).toBeNull();
});
