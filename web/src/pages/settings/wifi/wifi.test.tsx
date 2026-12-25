import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const rows = async (name: string) => (await screen.findAllByRole("heading", { name })).map((h) => h.closest("li")!);

test("says which Wi-Fi is in which VLAN, and that two in one can't be told apart", async () => {
  renderSettings("/settings/wifi");
  const [staff] = await rows("Northgate");
  expect(staff!.textContent).toContain("VLAN 10 at Office");
  expect(staff!.textContent).not.toContain("nobody can tell");
  const [guests] = await rows("Guests");
  expect(guests!.textContent).toContain("Guests 5 GHz is in that VLAN too, so nobody can tell which one a device is on.");
  expect(within(guests!).getByRole("link", { name: "50" }).getAttribute("href")).toBe("/?q=vlan%3A50");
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
  expect((await rows("Dock"))[0]!.textContent).toContain("VLAN 31 at Warehouse");
});

test("one that's there already says so at its name", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/wifi");
  await user.click(await screen.findByRole("button", { name: "Add a name" }));
  await user.selectOptions(screen.getByLabelText("Site"), "Office");
  await user.type(screen.getByLabelText("VLAN"), "50");
  await user.type(screen.getByLabelText("Name of the Wi-Fi"), "Guests{Enter}");
  expect(await screen.findByRole("textbox", { name: "Name of the Wi-Fi", description: /VLAN 50 has that name already/ })).toBeTruthy();
});

test("removing one leaves the other name of the VLAN alone", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/wifi");
  await user.click(await screen.findByRole("button", { name: "Remove Guests 5 GHz, VLAN 50 at Office" }));
  await user.click(screen.getByRole("button", { name: "Remove the name" }));
  await screen.findByText("Removed Guests 5 GHz.");
  expect(screen.queryByRole("heading", { name: "Guests 5 GHz" })).toBeNull();
  expect((await rows("Guests"))[0]!.textContent).not.toContain("nobody can tell");
});

test("without any, it says where to find out, and without a site what comes first", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/wifi", { api: { ...sample, network: async () => ({ ...(await sample.network()), wifiNames: [] }) } });
  expect(await screen.findByText(/access points' settings say which Wi-Fi is in which VLAN/)).toBeTruthy();
});

test("without a site there's nothing to add it to", async () => {
  renderSettings("/settings/wifi", { api: createSampleSettings({ empty: true }) });
  expect(await screen.findByText(/Names belong to a site/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Add a name" })).toBeNull();
});
