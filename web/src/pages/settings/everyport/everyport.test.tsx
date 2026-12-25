import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { EveryPort, EveryPortEstimate, SettingsApi } from "../data/types";
import { renderSettings } from "../testing";

const at = "/settings/every-port";
const lan = { id: "lan", name: "main" };
const usual: EveryPortEstimate = { space: lan, devices: 214, routed: 214, silent: 0, days: 7, workers: 1, workersNeeded: 0, perHour: 83_480, mostPerHour: 108_000, measured: true };
const nobody = { total: 0, first: [] };
const everything: EveryPort = { available: true, enabled: false, answered: false, estimates: [usual], ranges: [], machines: nobody, printers: nobody, troubled: nobody, unscanned: nobody, neighbors: 0, settingDiffers: false };

const showing = (some: Partial<EveryPort>, more: Partial<SettingsApi> = {}) => renderSettings(at, { api: { everyPort: async () => ({ ...everything, ...some }), ...more } });
const page = async () => {
  await screen.findByRole("heading", { level: 1, name: "Every port" });
  await screen.findByRole("heading", { level: 2, name: "Your ranges" });
  return document.querySelector(".section__body")!.textContent;
};

test("where nobody can have it, the page says so, and the menu doesn't lead there", async () => {
  renderSettings(at);
  await screen.findByText("That isn't available yet. Each device gets its usual scan.");
  expect(screen.queryByRole("button", { name: /every port/ })).toBeNull();
  expect(screen.queryByRole("link", { name: "Every port" })).toBeNull();
});

test("the menu leads there, and it asks only once for all of it", async () => {
  const everyPort = vi.fn(async (_brief: boolean) => everything);
  renderSettings("/settings/ports", { api: { everyPort } });
  await screen.findAllByRole("link", { name: "Every port" });
  const menu = within(screen.getByRole("navigation", { name: "Settings" })).getAllByRole("link").map((link) => link.textContent);
  expect(menu[menu.indexOf("Every port") - 1]).toBe("Network gear");
  expect(everyPort.mock.calls.map(([brief]) => brief)).toEqual([true]); // the rest takes the server a while
});

test("says what it takes before somebody presses anything", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ everyPort: true });
  const setEveryPort = vi.fn(sample.setEveryPort);
  renderSettings(at, { api: { ...sample, setEveryPort } });
  const text = await page();
  expect(text).toContain("7 days for a round over 214 devices");
  expect(text).toContain("About 83,480 connections an hour on average go through your router for this, and up to 30 a second while it runs");
  expect(text).toContain("a small one can run out of room");
  expect(text).toContain("It's off.");
  const parts = within(screen.getByRole("list", { name: "The parts of a round" })).getAllByRole("listitem");
  expect(parts).toHaveLength(7);
  expect(parts[0]!.textContent).toBe("Day 1");
  expect(parts[6]!.textContent).toBe("Day 7");

  const button = screen.getByRole("button", { name: "Scan every port" });
  // Whether it's on comes first, and what it takes after that.
  expect(button.compareDocumentPosition(screen.getByText("7 days")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(document.getElementById(button.getAttribute("aria-describedby")!)!.textContent).toContain("A security system may take this for an attack");
  await user.click(button);
  expect(setEveryPort).toHaveBeenCalledWith(true);
  await screen.findByRole("button", { name: "Stop scanning every port" });
  expect(screen.getByText(/the first seventh comes with the scan after that/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Stop scanning every port" }));
  await screen.findByRole("button", { name: "Scan every port" });
});

test("who's left out, why, and a range that somebody leaves out", async () => {
  const user = userEvent.setup();
  renderSettings(at, { api: createSampleSettings({ everyPort: true }) });
  const text = await page();
  expect(text).toContain("1 machine or medical device");
  expect(text).toMatch(/because of plc-dock/);
  expect(text).toContain("That leaves out 6 more devices.");
  expect(text).toContain("printer-hall, printer-office, a device without a name");
  expect(text).toContain("1 device with trouble");
  expect(text).toMatch(/1 device that no scan gets through.*relay-shed/);
  const ranges = screen.getByRole("region", { name: "Your ranges" });
  const entry = () => within(ranges).getAllByRole("heading", { name: "192.0.2.0/24" })[0]!.closest("li")!;
  expect(entry().textContent).toContain("Takes part.");
  await user.click(within(entry()).getByRole("button", { name: /^Leave it out/ }));
  await waitFor(() => expect(entry().textContent).toContain("Somebody has left it out."));
  await user.click(within(entry()).getByRole("button", { name: /^Include it/ }));
  await waitFor(() => expect(entry().textContent).toContain("Takes part."));
});

test.each<[string, Partial<EveryPortEstimate>, string[], string[]]>([
  ["workers that are busy", { days: 21, limit: "workers", workersNeeded: 3 }, ["21 days for a round", "on some days there's no place free", "It takes 3 workers for a round in about 7 days."], []],
  ["workers without any time", { days: 0, limit: "workers", workers: 2, workersNeeded: 6, perHour: 0 }, ["No round yet", "2 workers are busy with the usual scans here, so there's no time for this. It takes 6 workers"], ["connections an hour"]],
  ["routers", { days: 60, limit: "routers" }, ["60 days for a round", "More workers don't help with that"], ["It takes"]],
  ["routers without any room", { days: 0, limit: "routers", perHour: 0 }, ["No round yet", "there's no room for this"], ["connections an hour"]],
  ["no worker", { days: 0, workers: 0, problem: "no_worker" }, ["No worker is there for these devices"], ["connections an hour"]],
  ["an old worker", { days: 0, problem: "old_worker" }, ["It begins once every worker for these devices has this version."], ["connections an hour"]],
  ["devices next to a worker", { routed: 40, perHour: 15_600 }, ["About 15,600 connections an hour on average", "That's for the 40 devices that may be behind one."], ["It's less if a worker"]],
  ["one that may be behind a router", { routed: 1, perHour: 390 }, ["That's for the 1 device that may be behind one."], []],
  ["no router at all", { routed: 0, perHour: 0 }, ["7 days for a round", "Nothing of this goes through a router"], ["connections an hour"]],
  ["devices that answer nobody", { silent: 1 }, ["That doesn't count 1 device that answers nothing but an eye", "about 9 months"], []],
  ["nothing measured", { measured: false }, ["No scan has ended here yet"], []],
])("is honest about %s", async (_, some, says, not) => {
  showing({ estimates: [{ ...usual, ...some }] });
  const text = await page();
  for (const one of says) expect(text).toContain(one);
  for (const one of not) expect(text).not.toContain(one);
});

test("a round that takes longer has longer parts", async () => {
  showing({ estimates: [{ ...usual, days: 21, limit: "workers", workersNeeded: 3 }] });
  await page();
  const days = within(screen.getByRole("list", { name: "The parts of a round" })).getAllByRole("listitem").map((li) => li.querySelector("b")!.textContent);
  expect(days).toEqual(["Day 3", "Day 6", "Day 9", "Day 12", "Day 15", "Day 18", "Day 21"]);
});

test("says that it's a trial, with whom, and that some IDs are wrong", async () => {
  showing({ trial: { total: 2, first: [{ id: "a", name: "tank" }, { id: "b", name: "plug" }], unknown: 1, missing: [{ id: "old-part", name: "nas" }] } });
  const text = await page();
  expect(text).toContain("This is a trial with 2 devices. All others only get their usual scan");
  expect(text).toContain("tank, plug");
  expect(text).toContain("One ID in the trial's setting is no device's.");
  expect(text).toContain("devices in the same range as one of these get about 100 more ports in their daily scan, until one such scan has got to its end and something has answered. After that, their scans are as before.");
  expect(text).toContain("nas was merged from several, and doesn't take part until old-part is in the trial's setting, too.");
  expect(text).toContain("takes about three weeks for a round");
  expect(text).toContain("wake it before you call it harm");
  expect(text).not.toContain("PANOPTES_EVERY_PORT_ONLY");
});

const trial = { total: 1, first: [{ id: "a", name: "tank" }], unknown: 0, missing: [] };

test("can't be switched on while the setting has changed without a restart, and says what to do", async () => {
  const setEveryPort = vi.fn(async () => {});
  showing({ trial, settingDiffers: true }, { setEveryPort });
  const text = await page();
  expect(text).toContain("what sends the scans still goes by the one from before");
  expect(text).toContain("Restart all of Panoptes");
  const button = screen.getByRole<HTMLButtonElement>("button", { name: "Scan every port" });
  expect(button.disabled).toBe(true);
  expect(button.getAttribute("aria-describedby")!.split(" ").map((id) => document.getElementById(id)!.textContent).join()).toContain("Until then, this can't be switched on.");
});

test("can be switched off all the same", async () => {
  const user = userEvent.setup();
  const setEveryPort = vi.fn(async () => {});
  showing({ trial, enabled: true, answered: true, settingDiffers: true }, { setEveryPort });
  await page();
  await user.click(screen.getByRole("button", { name: "Stop scanning every port" }));
  expect(setEveryPort).toHaveBeenCalledWith(false);
});

test("says nothing of a restart if both go by the same", async () => {
  showing({ trial });
  expect(await page()).not.toContain("Restart");
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Scan every port" }).disabled).toBe(false);
});

test("doesn't speak of a trial if it's for all", async () => {
  showing({});
  expect(await page()).not.toContain("trial");
});

test("nobody to try, and nobody left out", async () => {
  showing({ estimates: [] });
  const text = await page();
  expect(text).toContain("Nobody would take part");
  expect(text).toContain("No device here is known to be a machine");
});

test("each address space has its own estimate, and hostile names stay text", async () => {
  showing({
    estimates: [usual, { ...usual, space: { id: "lab", name: "lab" }, devices: 3 }],
    machines: { total: 9, first: [{ id: "x", name: "<img src=x>\u202e" }] },
    ranges: [{ id: "r", cidr: "192.0.2.0/24", space: lan, off: false, because: { id: "x", name: "<img src=x>\u202e" } }],
  });
  const text = await page();
  expect(text).toContain("for a round over 3 devices");
  expect(screen.getByRole("heading", { level: 2, name: "lab" })).toBeTruthy();
  expect(text).toContain("and 8 more");
  expect(text).not.toContain("\u202e");
  expect(document.querySelector("img[src=x]")).toBeNull();
});

test("says why if it can't be switched on", async () => {
  const user = userEvent.setup();
  showing({}, { setEveryPort: createSampleSettings().setEveryPort });
  await page();
  await user.click(screen.getByRole("button", { name: "Scan every port" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/this version can't scan every port/i);
});
