import { screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { fakeAuth } from "../../test/render";
import { renderSettings } from "./testing";

const sections = async () =>
  within(await screen.findByRole("navigation", { name: "Settings" }))
    .getAllByRole("link")
    .map((a) => a.textContent);

test("administrators get every section", async () => {
  const app = renderSettings("/settings");
  const names = await sections();
  expect(names).toContain("People");
  expect(names.at(-1)).toBe("Your account");
  // The bare address leads to the first one.
  expect(app.location()).not.toBe("/settings");
  expect(screen.getByRole("link", { name: "Settings" }).getAttribute("aria-current")).toBe("page");
});

test("editors get their account, the DHCP servers and the automatic tags", async () => {
  const app = renderSettings("/settings", { auth: fakeAuth({ signedIn: { role: "member" } }) });
  expect(await sections()).toEqual(["Your account", "DHCP servers", "Automatic tags"]);
  expect(app.location()).toBe("/settings/account");
});

test("viewers get their account, and see why devices have tags that nobody gave them", async () => {
  const app = renderSettings("/settings", { auth: fakeAuth({ signedIn: { role: "viewer" } }) });
  expect(await sections()).toEqual(["Your account", "Automatic tags"]);
  expect(app.location()).toBe("/settings/account");
});

test("a member who opens an administrator's section is told why it's not there", async () => {
  const calls: string[] = [];
  renderSettings("/settings/people", {
    auth: fakeAuth({ signedIn: { role: "member" } }),
    api: {
      users: async () => {
        calls.push("users");
        return [];
      },
    },
  });
  await screen.findByRole("heading", { name: "Only administrators can see this" });
  expect(calls).toEqual([]);
});

test("a section that doesn't exist leads back", async () => {
  renderSettings("/settings/nope");
  await screen.findByRole("heading", { name: "There's no such setting" });
  expect(screen.getByRole("link", { name: "Go to the settings you have" }).getAttribute("href")).toBe("/settings");
});

test("the menu says what each group of settings is about", async () => {
  renderSettings("/settings");
  const menu = within(await screen.findByRole("navigation", { name: "Settings" }));
  const linksOf = (name: string) => within(menu.getByRole("list", { name })).getAllByRole("link").map((a) => a.textContent);
  expect(linksOf("Scanning")).toEqual(["Eyes", "Workers", "Sites", "Ranges", "Network gear", "SNMP logins", "Exclusions"]);
  expect(linksOf("Devices")).toContain("MAC addresses");
  expect(linksOf("Access")).toEqual(["People", "Signing in", "Log of changes"]);
});

test.each(["/settings/keys", "/settings/script-keys"])("%s leads to where the keys are now", async (old) => {
  const app = renderSettings(old);
  await screen.findByRole("heading", { name: "There's no page at this address" }); // it isn't in this test
  expect(app.location()).toBe("/api-calls");
});
