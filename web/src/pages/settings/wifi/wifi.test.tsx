import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { WifiPlace } from "../data/types";
import { renderSettings } from "../testing";

const entries = async (name: string) => (await screen.findAllByRole("heading", { name })).map((h) => h.closest("li")!);
const office = { id: "site_office", name: "Office" };
const place = (name: string, vlan: number, more: Partial<WifiPlace> = {}): WifiPlace => ({ name, site: office, vlan, vlanName: "", now: 0, learned: true, ...more });
const showWith = (places: WifiPlace[]) => renderSettings("/settings/wifi", { api: { ...createSampleSettings(), wifi: async () => places } });

test("one Wi-Fi is one entry, with the VLANs that it leads to at each site", async () => {
  renderSettings("/settings/wifi");
  const all = await entries("Northgate");
  expect(all).toHaveLength(1); // somebody has entered it for one of these VLANs too
  const [northgate] = all;
  expect([...northgate!.querySelectorAll("p")].map((p) => p.textContent)).toEqual(["Office: VLAN 10 clients (41 now), VLAN 20 students (212 now)", "Warehouse: VLAN 70 clients (9 now)"]);
  expect(within(northgate!).getByRole("link", { name: "students" }).getAttribute("href")).toBe("/?q=vlan%3A20+site%3AOffice");
  expect(within(northgate!).getByRole("link", { name: "Northgate" }).getAttribute("href")).toBe("/?q=wifi%3ANorthgate");
  expect(within(northgate!).queryByRole("button")).toBeNull();
  // A VLAN without a name of its own leads to its devices all the same.
  const [scanners] = await entries("Scanners");
  expect(scanners!.textContent).toContain("Warehouse: VLAN 30 (12 now)");
  expect(within(scanners!).getByRole("link", { name: "VLAN 30" }).getAttribute("href")).toBe("/?q=vlan%3A30+site%3AWarehouse");
});

test("a Wi-Fi that only access points know says how many have it", async () => {
  renderSettings("/settings/wifi");
  const [media] = await entries("Media");
  expect(media!.textContent).toContain("Office: 3 access points, VLAN not known");
  cleanup();
  showWith([place("Media", 0, { points: 1 })]);
  expect((await entries("Media"))[0]!.textContent).toContain("Office: 1 access point, VLAN not known");
});

test("the page says what it is in one sentence", async () => {
  renderSettings("/settings/wifi");
  expect(await screen.findByText("Learned from sign-ins and access points: which Wi-Fi leads to which VLAN.")).toBeTruthy();
});

test("what somebody has added is below, one entry for each Wi-Fi too", async () => {
  renderSettings("/settings/wifi");
  const part = (await screen.findByRole("heading", { name: "Added by hand" })).closest("section")!;
  expect(within(part).getAllByRole("listitem").map((li) => li.querySelector("h3")!.textContent)).toEqual(["Workshop"]);
  expect([...(await entries("Workshop"))[0]!.querySelectorAll("p")].map((p) => p.textContent)).toEqual(["Office: VLAN 60 (0 now)", "Warehouse: VLAN 61 tools (4 now)"]);
});

test("adding one takes a site, a VLAN and a name", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const addWifiName = vi.fn(sample.addWifiName);
  renderSettings("/settings/wifi", { api: { ...sample, addWifiName } });
  await user.click(await screen.findByRole("button", { name: "Add a name" }));
  await user.type(screen.getByLabelText("Name of the Wi-Fi"), " Dock ");
  await user.type(screen.getByLabelText("VLAN"), "31");
  await user.selectOptions(screen.getByLabelText("Site"), "Warehouse");
  await user.click(screen.getByRole("button", { name: "Add the name" }));
  await screen.findByText("Added Dock for VLAN 31.");
  expect(addWifiName).toHaveBeenCalledWith(expect.stringContaining("warehouse"), 31, "Dock");
  expect((await entries("Dock"))[0]!.textContent).toContain("Warehouse: VLAN 31 (0 now)");
});

test("adding what sign-ins say already gives no second entry", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/wifi");
  await user.click(await screen.findByRole("button", { name: "Add a name" }));
  await user.selectOptions(screen.getByLabelText("Site"), "Office");
  await user.type(screen.getByLabelText("VLAN"), "20");
  await user.type(screen.getByLabelText("Name of the Wi-Fi"), "Northgate{Enter}");
  await screen.findByText("Added Northgate for VLAN 20, which was learned already.");
  expect(await entries("Northgate")).toHaveLength(1);
});

test("one that somebody has added already says so at its name", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/wifi");
  await user.click(await screen.findByRole("button", { name: "Add a name" }));
  await user.selectOptions(screen.getByLabelText("Site"), "Office");
  await user.type(screen.getByLabelText("VLAN"), "60");
  await user.type(screen.getByLabelText("Name of the Wi-Fi"), "Workshop{Enter}");
  expect(await screen.findByRole("textbox", { name: "Name of the Wi-Fi", description: /VLAN 60 has that name already/ })).toBeTruthy();
});

test("removing one asks which VLAN if there are several, and leaves the others alone", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/wifi");
  await user.click(await screen.findByRole("button", { name: "Remove Workshop" }));
  await user.selectOptions(screen.getByLabelText("VLAN"), "61 at Warehouse");
  await user.click(screen.getByRole("button", { name: "Remove the name" }));
  await screen.findByText("Removed Workshop from VLAN 61.");
  expect((await entries("Workshop"))[0]!.textContent).not.toContain("Warehouse");
  await user.click(screen.getByRole("button", { name: "Remove Workshop" }));
  expect(screen.getByText("Devices in VLAN 60 lose this name.")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Remove the name" }));
  await screen.findByText("Removed Workshop from VLAN 60.");
  expect(screen.queryByRole("heading", { name: "Workshop" })).toBeNull();
});

test("without any, it says that they come by themselves", async () => {
  showWith([]);
  const empty = (await screen.findByText("No Wi-Fi names yet")).closest("section")!;
  expect(empty.textContent).toContain("They appear by themselves once a sign-in server or an access point reports them.");
  expect(within(empty).getByRole("link", { name: "sign-in server" }).getAttribute("href")).toBe("/settings/sign-in-servers");
  expect(await screen.findByRole("button", { name: "Add a name" })).toBeTruthy();
});

test("a hostile name stays text, in every place", async () => {
  showWith([place("<b>Free</b>", 10, { vlanName: "a\u202eb", now: 1234 })]);
  const [entry] = await entries("<b>Free</b>");
  expect(entry!.querySelector("b")).toBeNull();
  expect(entry!.textContent).not.toContain("\u202e");
  expect(entry!.textContent).toContain("(1,234 now)");
});

test("without a site there's nothing to add it to", async () => {
  renderSettings("/settings/wifi", { api: createSampleSettings({ empty: true }) });
  expect(await screen.findByText(/Names belong to a site/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Add a name" })).toBeNull();
});
