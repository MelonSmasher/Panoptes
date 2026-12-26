import { screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { createSampleApi } from "../data/sample";
import { renderSearch } from "../testing";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

test("a device's page says which server has leased it an address, and until when", async () => {
  renderSearch("/device/dev_02");
  const leased = (await screen.findByText("Leased", { selector: "dt" })).nextElementSibling!;
  expect(leased.textContent).toMatch(/^192\.0\.2\.62 by DHCP East, until [A-Z][a-z]+ \d+/);
  expect(screen.queryByText("Set aside", { selector: "dt" })).toBeNull();
});

test("an address that's only set aside for it isn't called leased", async () => {
  renderSearch("/device/dev_03");
  const aside = (await screen.findByText("Set aside", { selector: "dt" })).nextElementSibling!;
  expect(aside.textContent).toBe("192.0.2.63 by DHCP East");
  expect(screen.queryByText("Leased", { selector: "dt" })).toBeNull();
});

test("a name from a lease isn't a link to an eye", async () => {
  const tank = await createSampleApi().device("dev_02");
  const at = new Date(Date.now() - 5 * 60_000);
  const name = { name: "tank", primary: true, reports: [{ method: "lease", eye: { id: "lease", name: "the leases of DHCP servers" }, firstSeen: at, lastSeen: at }] };
  renderSearch("/device/dev_02", { device: async () => ({ ...tank, hostnames: [name] }) });
  const said = (await screen.findByText(/^DHCP lease/)).closest("li")!;
  expect(said.textContent).toBe("DHCP lease, 5 minutes ago");
  expect(said.querySelector("a")).toBeNull();
});

test("a name from a sign-in says which server it's from, and isn't a link to an eye", async () => {
  const tank = await createSampleApi().device("dev_02");
  const at = new Date(Date.now() - 5 * 60_000);
  const name = { name: "PC-042", primary: true, reports: [{ method: "sign_in", eye: { id: "nps", name: "East\u202e" }, firstSeen: at, lastSeen: at }] };
  renderSearch("/device/dev_02", { device: async () => ({ ...tank, hostnames: [name] }) });
  const said = (await screen.findByText(/^Sign-in to the network/)).closest("li")!;
  expect(said.textContent).toBe("Sign-in to the network, by East\\u202e, 5 minutes ago");
  expect(said.querySelector("a")).toBeNull();
});
