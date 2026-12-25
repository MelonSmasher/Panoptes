import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { ConnectError, Code } from "@connectrpc/connect";
import { fakeAuth } from "../../../test/render";
import { createSampleSettings } from "../data/sample";
import type { DoubtedClock } from "../data/types";
import { renderSettings } from "../testing";

const then = async (when: string) => (await screen.findByRole("heading", { name: new RegExp(`^${when}`) })).closest("li")!;

test("says what would go now and later, and that nobody can undo it", async () => {
  renderSettings("/settings/old-devices");
  const later = await then("In half a year");
  expect(later.textContent).toContain("23 of 214 devices would go");
  expect(within(later).getAllByRole("link")).toHaveLength(5);
  expect(later.textContent).toMatch(/iPad .*and 18 more/);
  expect(later.textContent).toContain("2 are as old and would stay, because of network settings, switch use or changes people made to them.");
  expect((await then("Today")).textContent).toContain("0 of 214 devices would go");
  expect((await then("In two years")).textContent).toContain("10 are as old and would stay: 9 because of network settings, switch use or changes people made to them, and 1 because of an alert.");
  const page = screen.getByRole("main").textContent!;
  expect(page).toContain("once nobody has seen it for 2 years, or for half a year if its MAC address is randomized");
  expect(page).toContain("Nobody can undo that.");
  expect(page).toContain("hidden for at least seven days");
  expect(page).toContain("one run, which checks up to 500 devices");
  expect(page).toContain("Each is checked again before deletion.");
  expect(page).toContain("Nothing is deleted by itself. Manual deletion is off.");
});

test("only shows, and has nothing to turn it on with", async () => {
  renderSettings("/settings/old-devices");
  await then("Today");
  const section = screen.getByRole("heading", { level: 1, name: "Old devices" }).closest("section")!;
  for (const role of ["checkbox", "switch", "radio"]) expect(within(section).queryByRole(role)).toBeNull();
  expect(within(section).queryByRole("button", { name: /turn|delete|save/i })).toBeNull();
});

test("goes by what's set", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), byAge: true, byHand: true, keptDays: 400, randomizedDays: 90 }) } });
  await then("Today");
  const page = screen.getByRole("main").textContent!;
  expect(page).toContain("Old devices are deleted by themselves. Administrators can delete a device on its page.");
  expect(page).toContain("A device can go once nobody has seen it for 400 days, or for 90 days");
});

test("says so if it can't be told", async () => {
  renderSettings("/settings/old-devices", { api: { oldDevices: () => Promise.reject(new ConnectError("it took too long", Code.DeadlineExceeded)) } });
  expect((await screen.findByRole("alert")).textContent).toBeTruthy();
});

test("only administrators see it", async () => {
  renderSettings("/settings/old-devices", { auth: fakeAuth({ signedIn: { username: "kim", role: "member" } }) });
  await screen.findByRole("heading", { name: "Only administrators can see this" });
});

test("automatic deletion can be on while manual deletion is off", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), byAge: true }) } });
  await then("Today");
  const page = screen.getByRole("main").textContent!;
  expect(page).toContain("Old devices are deleted by themselves. Manual deletion is off.");
  expect(page).not.toContain("stays for good");
});

test("an older server without forecasts does not look like an empty inventory", async () => {
  renderSettings("/settings/old-devices", { api: { oldDevices: () => Promise.reject(new ConnectError("unsupported", Code.Unimplemented)) } });
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByText("There are no devices yet")).toBeNull();
});

test("does not show an earlier forecast when a fresh check fails", async () => {
  const sample = createSampleSettings();
  let offline = false;
  const app = renderSettings("/settings/old-devices", {
    api: { oldDevices: async () => {
      if (offline) throw new ConnectError("offline", Code.Unavailable);
      return sample.oldDevices();
    } },
  });
  await then("Today");
  await app.go("/");
  offline = true;
  await app.go("/settings/old-devices");
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "Today" })).toBeNull();
});

test("asks for the date if the clock has jumped, and doesn't say what the server has", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const said: string[] = [];
  let clock: DoubtedClock | undefined = { day: "2036-12-24", trusted: "2026-12-24", days: 0, person: true };
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), clock }), confirmClock: async (day) => {
          said.push(day);
          if (day !== "2036-12-24") throw new ConnectError("you say that it's 2026-12-25, and this server has 2036-12-24", Code.FailedPrecondition);
          clock = undefined;
        } } });
  const asks = (await screen.findByRole("heading", { name: "What's today's date?" })).closest("section")!;
  expect(asks.textContent).toContain("history is only deleted if it was too old by December 24, 2026, the last day without doubt.");
  expect(asks.textContent).toContain("can't be undone");
  expect(asks.textContent).not.toContain("2036"); // or somebody types that
  const date = within(asks).getByLabelText<HTMLInputElement>(/Today's date/);
  expect(date.value).toBe("");
  await user.type(date, "2026-12-25");
  await user.click(within(asks).getByRole("button", { name: "Confirm the date" }));
  expect((await within(asks).findByRole("alert")).textContent).toMatch(/2026-12-25.*2036-12-24/);
  await user.clear(date);
  await user.type(date, "2036-12-24");
  await user.click(within(asks).getByRole("button", { name: "Confirm the date" }));
  await waitFor(() => expect(screen.queryByText("What's today's date?")).toBeNull());
  expect(said).toEqual(["2026-12-25", "2036-12-24"]);
});

test("only says what's missing while it takes some days", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), clock: { day: "2026-12-24", days: 5, person: false } }) } });
  expect((await screen.findByText("Panoptes isn't sure of the date yet.")).closest("p")!.textContent).toContain("Until that's settled, no history is deleted. That takes 5 more days on which Panoptes is running.");
  expect(screen.queryByRole("button", { name: "Confirm the date" })).toBeNull();
});
