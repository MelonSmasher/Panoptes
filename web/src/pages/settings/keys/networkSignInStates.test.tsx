import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import { renderSearch } from "../../search/testing";
import { renderSettings } from "../testing";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

afterEach(() => sessionStorage.clear());

test("setup, silence and reasons for skipped records are visible to administrators", async () => {
  sessionStorage.setItem("panoptes.sample-session", "full");
  const user = userEvent.setup();
  renderSettings("/settings/sign-in-servers");
  const east = (await screen.findByRole("heading", { name: "East" })).closest("li")!;
  expect(screen.getByRole("heading", { name: "Network sign-ins" })).toBeTruthy();
  expect(east.textContent).toContain("6 not taken");
  expect(east.textContent).not.toContain("ago at");
  expect(screen.getByText(/The server clock was about an hour ahead/)).toBeTruthy();
  expect(screen.getByText("Silent for over 10 minutes")).toBeTruthy();
  await user.click(within(east).getByText("Why records aren't taken"));
  expect(east.textContent).toContain("visitors");
  await user.click(screen.getByRole("link", { name: "How to set it up" }));
  const command = await screen.findByRole("group", { name: "Install in Windows PowerShell" });
  expect(command.querySelector("code")?.textContent).toBe(".\\Install-PanoptesSignIns.ps1");
  expect(screen.getByText("Where to send sign-ins")).toBeTruthy();
  expect(screen.getByText("The key")).toBeTruthy();
  expect(screen.getByText(/Panoptes source folder/)).toBeTruthy();
  expect(screen.getByText(/certificate authority/)).toBeTruthy();
  expect(screen.getByText(/64-bit Windows PowerShell/)).toBeTruthy();
  expect(screen.queryByText(/Event Log Readers|batch job|StateDirectory/)).toBeNull();
});

test("warns on a device about missing reports and counts days", async () => {
  sessionStorage.setItem("panoptes.sample-session", "full");
  renderSearch("/device/dev_02");
  const block = await screen.findByRole("region", { name: "Whose it is" });
  expect(block.textContent).toContain("Newer sign-ins may be missing");
  expect(block.textContent).toContain("on 8 of the last 90 days");
});

test("only a refused host name is not a sign-in", async () => {
  renderSearch("/device/dev_03");
  const block = await screen.findByRole("region", { name: "Whose it is" });
  expect(block.textContent).toContain("Calls itself PC-043, but the server refused that 2 minutes ago.");
  expect(block.textContent).not.toContain("Last signed in");
  expect(block.textContent).toMatch(/Sign-ins from .+ to .+ may be missing, because there's a gap in a server's log\./);
});

test("stopping reports keeps the records and shows when a limit was reached", async () => {
  sessionStorage.setItem("panoptes.sample-session", "full");
  const user = userEvent.setup();
  renderSettings("/settings/sign-in-servers");
  const east = (await screen.findByRole("heading", { name: "East" })).closest("li")!;
  expect(east.textContent).toContain("A limit was reached");
  await user.click(within(east).getByRole("button", { name: /Revoke/ }));
  await user.click(screen.getByRole("button", { name: "Revoke the key" }));
  expect(await screen.findByText("Key revoked. Past sign-ins are still available.")).toBeTruthy();
  expect((await screen.findByRole("heading", { name: "East" })).closest("li")!.textContent).toContain("256 stored");
});
