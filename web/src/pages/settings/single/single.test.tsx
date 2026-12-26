import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { hostile, shownAsTheyCame } from "../../../test/hostile";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const shown = vi.hoisted(() => ({ singleDevicesShown: true }));
vi.mock("./shown", () => shown);

const user = userEvent.setup();
const entry = async (name: string) => within((await screen.findByRole("heading", { name })).closest("li")!);
const press = (name: string | RegExp) => user.click(screen.getByRole("button", { name }));

test("each login says who is read with it, and who refuses it", async () => {
  renderSettings("/settings/snmp-logins");
  const printers = await entry("Printers");
  expect(printers.getByRole("link", { name: "prn-accounts" }).getAttribute("href")).toBe("/device/dev_04");
  expect(printers.getByText("The device refuses it")).toBeTruthy();
  expect((await entry("Label printers")).getByText(/isn't encrypted/)).toBeTruthy();
  const { violations } = await axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "best-practice"], rules: { "color-contrast": { enabled: false }, "html-has-lang": { enabled: false } } });
  expect(violations.map((v) => v.id)).toEqual([]);
});

test("a new passphrase is entered once for all of them", async () => {
  const api = createSampleSettings();
  const updateSingleLogin = vi.fn(api.updateSingleLogin);
  renderSettings("/settings/snmp-logins", { api: { ...api, updateSingleLogin } });
  await screen.findByRole("heading", { name: "Printers" });
  await press("Edit Printers");
  // One refuses it, so that's what somebody is here for.
  expect(screen.getByRole("checkbox", { name: "Enter a new login" })).toHaveProperty("checked", true);
  // What goes with it is said before, and not only once it's gone.
  const form = screen.getByLabelText("Passphrase for authentication").closest("form")!;
  expect(form.textContent).toContain("Enter it on prn-accounts first: what was read from it so far is deleted.");
  await user.type(screen.getByLabelText("Passphrase for authentication"), "third secret");
  await user.type(screen.getByLabelText("Passphrase for encryption"), "fourth secret");
  await press("Save the login");
  await screen.findByText("Saved Printers. The device that takes it is read anew now, and the first readings can take 15 minutes.");
  expect(updateSingleLogin).toHaveBeenCalledWith("single_printers", "Printers", { version: "v3", user: "panoptes", auth: "sha1", authPassphrase: "third secret", priv: "aes128", privPassphrase: "fourth secret" });
  await waitFor(() => expect(screen.queryByText(/refuses it/)).toBeNull());
});

test("SNMPv2c and v3 aren't exchanged while a device takes it", async () => {
  const api = createSampleSettings();
  await api.createSingleLogin("Unused", { version: "v2c", community: "readers", byVrf: {} });
  renderSettings("/settings/snmp-logins", { api });
  await screen.findByRole("heading", { name: "Printers" });
  await press("Edit Printers");
  expect(screen.queryByRole("radio", { name: "SNMPv2c" })).toBeNull();
  expect(screen.getByText(/It stays with SNMPv3 while devices take it/)).toBeTruthy();
  expect(screen.getByText("what was read from it so far is deleted.")).toBeTruthy();
  await press("Cancel");
  await press("Edit Unused");
  await user.click(screen.getByRole("checkbox", { name: "Enter a new login" }));
  expect(screen.getByRole("radio", { name: "SNMPv3" })).toBeTruthy();
});

test("deleting one says what stops", async () => {
  renderSettings("/settings/snmp-logins");
  await screen.findByRole("heading", { name: "Label printers" });
  await press("Delete Label printers");
  expect(screen.getByRole("group", { name: "Delete Label printers" }).textContent).toContain("prn-labels isn't read any more then");
  await press("Delete it, and stop reading");
  await screen.findByText("Label printers was deleted. 1 device isn't read any more.");
});

test("three hundred printers are folded away, and those that refuse it aren't", async () => {
  const [login] = await createSampleSettings().singleLogins();
  const devices = Array.from({ length: 300 }, (_, i) => ({ id: `d${i}`, name: `prn-${i}`, address: `192.0.2.${i % 250}`, refused: i === 299 }));
  renderSettings("/settings/snmp-logins", { api: { singleLogins: async () => [{ ...login!, devices }] } });
  const one = await entry(login!.name);
  expect(within(one.getByRole("list", { name: "Read with it" })).getAllByRole("listitem")[0]!.textContent).toContain("prn-299");
  expect(one.getByText("295 more")).toBeTruthy();
  expect(one.getByText(/1 device of 300 refuses it/)).toBeTruthy();
});

test("without a login, it says where to begin", async () => {
  renderSettings("/settings/snmp-logins", { api: createSampleSettings({ empty: true }) });
  expect(await screen.findByRole("heading", { name: "No login yet" })).toBeTruthy();
});

test("names are shown as text that may be hostile", async () => {
  renderSettings("/settings/snmp-logins", { api: hostile(createSampleSettings()) });
  await screen.findByRole("link", { name: /prn-accounts/ });
  for (const name of [/^Edit.*Printers/, /^Delete.*Printers/]) {
    await press(name);
    expect(shownAsTheyCame()).toEqual([]);
  }
});

test("the switches' page says that these are elsewhere", async () => {
  renderSettings("/settings/switches");
  expect((await screen.findByRole("link", { name: "logins of their own" })).getAttribute("href")).toBe("/settings/snmp-logins");
});

test("nothing leads there before it's switched on", async () => {
  // The menu is made when the page is loaded, so it's loaded anew.
  shown.singleDevicesShown = false;
  vi.resetModules();
  const again = await import("../testing");
  again.renderSettings("/settings/snmp-logins");
  await screen.findByText("There's no such setting");
  expect(screen.queryByRole("link", { name: "SNMP logins" })).toBeNull();
  shown.singleDevicesShown = true;
});

test("a new login says beforehand whom it goes to since a backup was restored", async () => {
  const api = createSampleSettings();
  const [login] = (await api.singleLogins()).filter((l) => l.name === "Printers");
  const device = login!.devices[0]!;
  for (const [devices, says] of [
    [[{ ...device, restored: true }], "Saving this sends the login to an address from the restored backup, and by now, another device can have it."],
    [[device, { ...device, id: "b" }], "Enter it on all 2 devices first: what was read from them so far is deleted."],
    [[device, { ...device, id: "b", restored: true }], "Saving this sends the login to an address from the restored backup"],
    [[device, { ...device, id: "b", restored: true }, { ...device, id: "c", restored: true }], "Saving this sends the login to 2 addresses from the restored backup, and by now, another device can have one of them."],
    [[device], undefined],
  ] as const) {
    renderSettings("/settings/snmp-logins", { api: { ...api, singleLogins: async () => [{ ...login!, devices: [...devices] }] } });
    await user.click(await screen.findByRole("button", { name: "Edit Printers" }));
    if (!screen.queryByLabelText("Passphrase for authentication")) await user.click(screen.getByRole("checkbox", { name: "Enter a new login" }));
    const text = (await screen.findByLabelText("Passphrase for authentication")).closest("form")!.textContent;
    if (says) expect(text).toContain(says);
    else expect(text).not.toContain("restored backup");
    cleanup();
  }
});

test("whoever comes because devices wait since a restore finds the new login open", async () => {
  const api = createSampleSettings();
  const [login] = (await api.singleLogins()).filter((l) => l.name === "Printers");
  for (const restored of [true, false]) {
    renderSettings("/settings/snmp-logins", { api: { ...api, singleLogins: async () => [{ ...login!, devices: [{ ...login!.devices[0]!, refused: false, restored }] }] } });
    await user.click(await screen.findByRole("button", { name: "Edit Printers" }));
    expect(screen.getByRole("checkbox", { name: "Enter a new login" })).toHaveProperty("checked", restored);
    cleanup();
  }
});
