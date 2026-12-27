import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import guide from "../../../../../docs/network-signins.md?raw";
import windowsTest from "../../../../../tools/nps/Test-ScheduledSignIns.ps1?raw";
import { fakeAuth } from "../../../test/render";
import { renderSettings } from "../testing";
import { installCommand, signInZip } from "./signInScripts";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

test("sign-in servers report gaps, show a key once and remove all its records", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sign-in-servers");
  const east = (await screen.findByRole("heading", { name: "East" })).closest("li")!;
  expect(east.textContent).toContain("256 stored");
  expect(east.textContent).toContain("Runs on tank");
  expect(within(east).getByRole("link", { name: "tank" }).getAttribute("href")).toBe("/device/dev_02");
  await user.click(within(east).getByText("Gaps in the log (1)"));
  expect(within(east).getAllByText(/From/)[0]!.querySelectorAll("time")).toHaveLength(2);
  await user.click(screen.getByRole("button", { name: "Add a server" }));
  await user.type(screen.getByLabelText("Server name"), "West");
  await user.click(screen.getByRole("button", { name: "Create the key" }));
  await user.click(await screen.findByRole("button", { name: "I've copied the key" }));
  expect(screen.queryByText("It isn't shown again.")).toBeNull();
  const west = (await screen.findByRole("heading", { name: "West" })).closest("li")!;
  await user.click(within(east).getByRole("button", { name: /Delete/ }));
  expect(await screen.findByText("9 devices have sign-ins from it.")).toBeTruthy();
  expect(screen.getByText(/are deleted for good\.$/).textContent).toBe("East, its sign-ins and its computer names are deleted for good.");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(within(west).getByRole("button", { name: /Delete/ }));
  await user.click(screen.getByRole("button", { name: "Delete the server" }));
  await screen.findByText("Deleted West and its sign-ins.");
  expect(screen.queryByRole("heading", { name: "West" })).toBeNull();
});

afterEach(() => vi.useRealTimers());

test("a new server needs a download, a command and the key, and the page says when it has reported", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  renderSettings("/settings/sign-in-servers", { auth: fakeAuth({ signedIn: { role: "admin", version: { name: "v1.4.0", since: new Date() } } }) });
  await user.click(await screen.findByRole("button", { name: "Add a server" }));
  await user.type(screen.getByLabelText("Server name"), "West");
  await user.click(screen.getByRole("button", { name: "Create the key" }));
  const steps = within((await screen.findByRole("heading", { name: "Paste the key" })).closest("ol")!);
  expect(steps.getAllByRole("heading").map((h) => h.textContent)).toEqual([
    "Download the scripts on the NPS server",
    "Run this there as an administrator, in the folder with the download",
    "Paste the key",
  ]);
  const download = steps.getByRole("link", { name: "Download" });
  expect(download.getAttribute("href")).toBe("/api/v1/setup/panoptes-signins-v1.4.0.zip");
  expect(steps.getByRole("group", { name: "The command that installs the scripts" }).querySelector("code")!.textContent)
    .toBe(installCommand(download.getAttribute("download")!));
  expect(steps.getByRole("group", { name: "The key" }).querySelector("code")!.textContent).toMatch(/^nps_/);
  const state = within(screen.getByRole("region", { name: "Whether it has worked" }));
  expect(state.getByRole("status").textContent).toBe("Waiting for West to report…");
  await vi.advanceTimersByTimeAsync(20000);
  expect(state.getByRole("status").textContent).toBe("West has reported.");
  await user.click(screen.getByRole("button", { name: "Done" }));
  expect(screen.queryByRole("group", { name: "The key" })).toBeNull();
});

test("the command is the one that's tried on Windows and that the guide has", () => {
  expect(signInZip("sha-3caf8513b54c")).toBe("panoptes-signins-sha-3caf8513b54c.zip");
  expect(signInZip("v1.4.0/a b")).toBe("panoptes-signins-v1.4.0-a-b.zip"); // as in setup_files_test.go
  expect(signInZip()).toBe("panoptes-signins-dev.zip");
  expect(windowsTest).toContain(installCommand("panoptes-signins-dev.zip"));
  expect(guide).toContain(installCommand("panoptes-signins-dev.zip"));
});
