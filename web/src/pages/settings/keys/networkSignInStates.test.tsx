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
  expect(east.textContent).toContain("Visitors");
  await user.click(screen.getByRole("link", { name: "Update the scripts" }));
  expect(await screen.findByRole("link", { name: "Download" })).toBeTruthy();
  expect(screen.getByRole("group", { name: "The command that installs the scripts" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: /^Press Enter when it asks for the key/ })).toBeTruthy();
  expect(screen.queryByText(/tools\/nps|source folder/)).toBeNull();
});

test("warns on a device about missing reports and counts days", async () => {
  sessionStorage.setItem("panoptes.sample-session", "full");
  renderSearch("/device/dev_02");
  const block = await screen.findByRole("region", { name: "Whose it is" });
  expect(block.textContent).toContain("Newer sign-ins, because a sign-in server has stopped reporting");
  expect(block.textContent).toContain("on 8 of the last 90 days");
});

test("only a refused host name is not a sign-in", async () => {
  renderSearch("/device/dev_03");
  const block = await screen.findByRole("region", { name: "Whose it is" });
  expect(block.textContent).toContain("Calls itselfPC-043, which the server refused 2 minutes ago");
  expect(block.textContent).not.toContain("Last sign-in");
  expect(block.textContent).toMatch(/Possible gapsSign-ins from .+ to .+/);
});

test("stopping reports keeps the records and shows when a limit was reached", async () => {
  sessionStorage.setItem("panoptes.sample-session", "full");
  const user = userEvent.setup();
  renderSettings("/settings/sign-in-servers");
  const east = (await screen.findByRole("heading", { name: "East" })).closest("li")!;
  expect(east.textContent).toContain("A limit was reached");
  await user.click(within(east).getByRole("button", { name: /Revoke/ }));
  await user.click(screen.getByRole("button", { name: "Revoke the key" }));
  expect(await screen.findByText("Key revoked.")).toBeTruthy();
  expect((await screen.findByRole("heading", { name: "East" })).closest("li")!.textContent).toContain("256 stored");
});
