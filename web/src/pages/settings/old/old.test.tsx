import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { ConnectError, Code } from "@connectrpc/connect";
import { fakeAuth } from "../../../test/render";
import { createSampleMonitor } from "../../monitor/data/sample";
import { createSampleSettings } from "../data/sample";
import type { DoubtedClock } from "../data/types";
import { renderSettings } from "../testing";

const then = async (when: string) => (await screen.findByRole("heading", { name: new RegExp(`^${when}`) })).closest("li")!;

const rules = () => screen.getByText("When a device could go").closest("details")!;

test("says what would go now and later", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/old-devices");
  const later = await then("In three years");
  expect(later.textContent).toContain("61 of 214 devices would go");
  expect(within(later).getAllByRole("link")).toHaveLength(5);
  expect(later.textContent).toMatch(/old-laser.*and 56 more/);
  expect((await then("In a year")).textContent).toContain("0 of 214 devices would go");
  expect((await then("Today")).textContent).toContain("0 of 214 devices would go");
  expect(within(later).getByText("10 are as old and would stay")).toBeTruthy();
  expect(later.textContent).not.toContain("because");
  const fold = rules();
  expect(fold.open).toBe(false);
  await user.click(within(fold).getByText("When a device could go"));
  expect(fold.open).toBe(true);
  expect(within(fold).getAllByRole("paragraph").map((p) => p.textContent)).toEqual([
    "A device has to be unseen for 800 days, or 450 with a randomized MAC address.",
    "A day only counts if every eye at its site was watching.",
    "One with a name, a tag or a note, or marked as known, stays.",
    "A notice goes out a week before the first ones go.",
  ]);
});

test("counts both alerts and devices people kept", async () => {
  const old = await createSampleSettings().oldDevices();
  old.forecasts[0]!.alerted = 1;
  old.forecasts[1]!.kept = 1;
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => old } });
  for (const when of ["Today", "In a year"]) {
    expect(within(await then(when)).getByText("1 is as old and would stay")).toBeTruthy();
  }
});

const theSwitch = (name: string) => screen.findByRole("button", { name });

test("the owner turns either on, after reading what goes and when", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const setDeletion = vi.fn(sample.setDeletion);
  renderSettings("/settings/old-devices", { api: { ...sample, setDeletion }, auth: fakeAuth({ signedIn: { owner: true } }) });
  await user.click(await theSwitch("Turn it on automatic deletion"));
  // What would go is on the same page, above the button that does it.
  await then("In three years");
  const form = within(screen.getByRole("group", { name: "Turn it on automatic deletion" }));
  expect(form.getByText("Devices that nobody has seen for 800 days, or 450 with a randomized MAC address, are deleted for good.")).toBeTruthy();
  expect(setDeletion).not.toHaveBeenCalled();
  await user.click(form.getByRole("button", { name: "Turn on automatic deletion" }));
  await screen.findByText("Automatic deletion is on.");
  await screen.findByRole("heading", { name: "Automatic deletion is on" });
  expect(setDeletion.mock.calls).toEqual([[{ byAge: true }]]);

  await user.click(await theSwitch("Turn it on deleting by hand"));
  await user.click(screen.getByRole("button", { name: "Turn on deleting by hand" }));
  await screen.findByRole("heading", { name: "Deleting by hand is on" });
  expect(setDeletion.mock.lastCall).toEqual([{ byHand: true }]);
});

test("another administrator only turns it off, and right away", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  await sample.setDeletion({ byAge: true });
  renderSettings("/settings/old-devices", { api: sample, auth: fakeAuth({ signedIn: { username: "ash", owner: false } }) });
  await screen.findByRole("heading", { name: "Deleting by hand is off" });
  expect(screen.getAllByText("Only the owner can turn it on.")).toHaveLength(1);
  await user.click(await theSwitch("Turn it off automatic deletion"));
  await screen.findByRole("heading", { name: "Automatic deletion is off" });
  expect(await screen.findAllByText("Only the owner can turn it on.")).toHaveLength(2);
  expect(screen.queryByRole("button", { name: /^Turn it/ })).toBeNull();
});

test("goes by what's set", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), byAge: true, byHand: true, keptDays: 400, randomizedDays: 90 }) } });
  await then("Today");
  expect(screen.getByRole("heading", { name: "Automatic deletion is on" })).toBeTruthy();
  expect(rules().textContent).toContain("400 days, or 90 with a randomized MAC address.");
});

test("says so if it can't be told", async () => {
  renderSettings("/settings/old-devices", { api: { oldDevices: () => Promise.reject(new ConnectError("it took too long", Code.DeadlineExceeded)) } });
  expect((await screen.findByRole("alert")).textContent).toBeTruthy();
});

test("shows what it knows if there are too many devices", async () => {
  const sample = createSampleSettings();
  const old = { ...(await sample.oldDevices()), byAge: true, incomplete: true, first: undefined };
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...old, forecasts: old.forecasts.slice(0, 1) }) } });
  await then("Today");
  expect(screen.getByRole("heading", { name: "Automatic deletion is on" })).toBeTruthy();
  expect(screen.getByText("There are too many devices to look at all of them right now.")).toBeTruthy();
  expect(screen.queryByText(/None of the devices/)).toBeNull();
  expect(screen.getByText(/Paused at/)).toBeTruthy();
  expect(screen.queryByRole("heading", { name: /^In a year/ })).toBeNull();
});

test.each([
  [3000, "3,000 old devices stay because nobody is looking at their network now."],
  [1, "1 old device stays because nobody is looking at its network now."],
])("says that %i stay where nobody is looking", async (waiting, says) => {
  const old = await createSampleSettings().oldDevices();
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...old, waiting }) } });
  expect(await screen.findByText(says)).toBeTruthy();
});

test("only administrators see it", async () => {
  renderSettings("/settings/old-devices", { auth: fakeAuth({ signedIn: { username: "kim", role: "member" } }) });
  await screen.findByRole("heading", { name: "Only administrators can see this" });
});

test("the shorter wait applies to a randomized address too", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), keptDays: 365, randomizedDays: 450 }) } });
  await then("Today");
  expect(rules().textContent).toContain("A device has to be unseen for 365 days.");
});

test.each([
  ["no channels", "/monitor/channels/add"],
  ["disabled", "/monitor/channels"],
  ["one site", "/monitor/alerts"],
  ["all sites", ""],
] as const)("the warning about deletion notices with %s", async (which, link) => {
  const sample = createSampleSettings();
  const monitor = createSampleMonitor();
  const channel = (await monitor.notifications()).channels[0]!;
  channel.settings.enabled = which !== "disabled";
  const api = { oldDevices: async () => ({ ...(await sample.oldDevices()), byAge: true }) };
  monitor.notifications = async () => ({
    channels: which === "no channels" ? [] : [channel],
    triggers: [{ id: "eye_offline", name: "Eye offline", perDevice: false, to: [{ channelId: channel.id, randomized: "alert", siteIds: which === "one site" ? ["hq"] : undefined }] }],
  });
  renderSettings("/settings/old-devices", { api, monitor });
  const state = (await screen.findByRole("heading", { name: "Automatic deletion is on" })).parentElement!;
  if (!link) {
    await waitFor(() => expect(within(state).queryByRole("status")).toBeNull());
    expect(within(state).queryByRole("alert")).toBeNull();
    return;
  }
  const warning = await within(state).findByRole("alert");
  expect(warning.textContent).toBe(`Nobody will get a deletion notice because ${within(warning).getByRole("link").textContent}.`);
  expect(within(warning).getByRole("link").getAttribute("href")).toBe(link);
});

test("a failed channel check leaves the forecast visible", async () => {
  const sample = createSampleSettings();
  const monitor = createSampleMonitor();
  monitor.notifications = () => Promise.reject(new ConnectError("offline", Code.Unavailable));
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), byAge: true }) }, monitor });
  expect((await screen.findByRole("alert")).textContent).toContain("couldn't check who gets deletion notices");
  expect((await then("In three years")).textContent).toContain("61 of 214 devices would go");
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

test("says that it's off and when the first ones would go", async () => {
  renderSettings("/settings/old-devices");
  const state = (await screen.findByRole("heading", { name: "Automatic deletion is off" })).parentElement!;
  expect(screen.getByText("Devices that nobody has seen for a very long time.")).toBeTruthy();
  expect(within(state).getAllByRole("paragraph").map((p) => p.textContent)).toEqual([expect.stringMatching(/^If it were on, nothing would go before [^.]+\.$/), "Only the owner can turn it on."]);
  expect(rules().open).toBe(false);
  const paused = screen.getByText(/^Paused at/).closest("li")!;
  expect(paused.textContent).toMatch(/^Paused at Cabin: the eye cabin hasn't been heard since [^.]+\.$/);
  expect(within(paused).getByRole("link").getAttribute("href")).toBe("/settings/eyes/eye_cabin");
  expect(screen.queryByText(/The last run was/)).toBeNull();
});

test("says what has gone while any go", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), byAge: true, first: new Date(Date.now() - 1000), ran: { at: new Date(), deleted: 1 }, deleted: 1312, paused: [] }) } });
  const state = (await screen.findByRole("heading", { name: "Automatic deletion is on" })).parentElement!;
  expect(state.textContent).toContain("Old devices are going now.");
  expect(screen.getByRole("main").textContent).not.toContain("urning it on");
  expect(state.textContent).toMatch(/The last run was at .* and deleted 1 device \(1,312 in total\)\.$/);
  expect(screen.queryByText(/Paused at/)).toBeNull();
});

test("says so if none can go", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), first: undefined }) } });
  expect(await screen.findByText(/None of the devices that are away can go\./)).toBeTruthy();
});

test("says what to do if there are no devices", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/old-devices", { api: { oldDevices: async () => ({ ...(await sample.oldDevices()), devices: 0 }) } });
  expect(await screen.findByRole("heading", { name: "There are no devices yet" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Automatic deletion is off" })).toBeTruthy();
  expect(screen.queryByText(/If it were on/)).toBeNull();
  expect(screen.getByRole("link", { name: "Add an eye" }).getAttribute("href")).toBe("/settings/eyes/add");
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
  expect(asks.textContent).toContain("Only history already too old on December 24, 2026 can be deleted.");
  expect(within(asks).getByText("Confirming the wrong date can permanently delete history.").closest("form")).toBeTruthy();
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
  expect(await screen.findByText("Panoptes needs 5 more days to check the server's date (December 24, 2026 UTC).")).toBeTruthy();
  expect(screen.getByText("No history can be deleted yet.")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Confirm the date" })).toBeNull();
});
