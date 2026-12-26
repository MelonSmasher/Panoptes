import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

test("says what's known, and what somebody has added", async () => {
  renderSettings("/settings/macs");
  expect((await row("06:00:5e")).textContent).toContain("Pods of the cluster in the lab");
  expect(within(await row("06:00:5e")).getByRole("button")).toBeTruthy();
  expect((await row("02:00:5e:10:00:00/28")).textContent).toContain("No note");
  const known = screen.getByRole("region", { name: "Built-in address blocks" });
  expect(within(known).getAllByRole("heading", { level: 3 }).map((h) => h.textContent)).toEqual(["02:42", "02:bf", "03:bf", "52:54:00"]);
  expect(within(known).queryByRole("button")).toBeNull();
  // What's recognized by itself comes first.
  expect(known.compareDocumentPosition(screen.getByRole("region", { name: "Your address blocks" })) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(screen.getByRole("link", { name: "devices with one" }).getAttribute("href")).toContain("randomized");
});

test("adding one says from when it counts", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const addMacBlock = vi.fn(sample.addMacBlock);
  renderSettings("/settings/macs", { api: { ...sample, addMacBlock } });
  await user.click(await screen.findByRole("button", { name: "Add a block" }));
  await user.type(screen.getByLabelText("How the addresses begin"), " 0A-00-5E ");
  await user.type(screen.getByLabelText("Who gives them out"), "The hypervisor{Enter}");
  await screen.findByText(/^Added 0a:00:5e\. Devices there are kept like any other/);
  expect(addMacBlock).toHaveBeenCalledWith("0A-00-5E", "The hypervisor");
  expect((await row("0a:00:5e")).textContent).toContain("The hypervisor");
});

test("one that every phone could have isn't taken, and says why", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/macs");
  await user.click(await screen.findByRole("button", { name: "Add a block" }));
  await user.type(screen.getByLabelText("How the addresses begin"), "02{Enter}");
  const field = await screen.findByRole("textbox", { name: "How the addresses begin", description: /phones make up addresses that begin like that/ });
  expect(document.activeElement).toBe(field);
});

test("removing one says what happens to its devices", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/macs");
  await user.click(await screen.findByRole("button", { name: "Remove 06:00:5e" }));
  expect(screen.getByText(/hidden after 30 days away again/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Remove the block" }));
  await screen.findByText("Removed 06:00:5e.");
  expect(screen.queryByRole("heading", { name: "06:00:5e" })).toBeNull();
});

test("without any of your own, it says what they're for", async () => {
  const sample = createSampleSettings({ empty: true });
  renderSettings("/settings/macs", { api: sample });
  expect(await screen.findByText(/Addresses that your own equipment gives out/)).toBeTruthy();
  expect(await row("02:42")).toBeTruthy();
});
