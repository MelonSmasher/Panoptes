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
  expect(text).toContain("About 83,480 more connections an hour through your router, and up to 30 a second.");
  expect(text).toContain("It's off.");
  const parts = within(screen.getByRole("list", { name: "The parts of a round" })).getAllByRole("listitem");
  expect(parts).toHaveLength(7);
  expect(parts[0]!.textContent).toBe("Day 1");
  expect(parts[6]!.textContent).toBe("Day 7");

  const button = screen.getByRole("button", { name: "Scan every port" });
  // Whether it's on comes first, and what it takes after that.
  expect(button.compareDocumentPosition(screen.getByText("7 days")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(document.getElementById(button.getAttribute("aria-describedby")!)!.textContent).toMatch(/^A security system may take this for an attack\..*for good\.$/);
  await user.click(button);
  expect(setEveryPort).toHaveBeenCalledWith(true);
  await screen.findByRole("button", { name: "Stop scanning every port" });
  expect(screen.getByText(/begins with each device's next daily scans/)).toBeTruthy();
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
  // The address space only tells two apart that have the same addresses.
  expect(entry().textContent).toContain("address space");
  expect(within(ranges).getByRole("heading", { name: "198.51.100.0/24" }).closest("li")!.textContent).not.toContain("address space");
  expect(entry().textContent).toContain("Takes part.");
  await user.click(within(entry()).getByRole("button", { name: /^Leave it out/ }));
  await waitFor(() => expect(entry().textContent).toContain("Somebody has left it out."));
  await user.click(within(entry()).getByRole("button", { name: /^Include it/ }));
  await waitFor(() => expect(entry().textContent).toContain("Takes part."));
});

test.each<[string, Partial<EveryPortEstimate>, string[], string[]]>([
  ["workers that are busy", { days: 21, limit: "workers", workersNeeded: 3 }, ["21 days for a round", "It takes 3 workers for a round in about 7 days."], []],
  ["workers without any time", { days: 0, limit: "workers", workers: 2, workersNeeded: 6, perHour: 0 }, ["No round yet", "2 workers are busy with the usual scans. It takes 6 workers"], ["connections an hour"]],
  ["routers", { days: 60, limit: "routers" }, ["60 days for a round", "It only goes faster with a worker in the same network as the devices."], ["It takes"]],
  ["routers without any room", { days: 0, limit: "routers", perHour: 0 }, ["No round yet", "This takes a worker in the same network as the devices."], ["connections an hour"]],
  ["no worker", { days: 0, workers: 0, problem: "no_worker" }, ["No worker is there for these devices"], ["connections an hour"]],
  ["an old worker", { days: 0, problem: "old_worker" }, ["It begins once every worker for these devices has this version."], ["connections an hour"]],
  ["devices next to a worker", { routed: 40, perHour: 15_600 }, ["About 15,600 more connections an hour through your router"], []],
  ["no router at all", { routed: 0, perHour: 0 }, ["7 days for a round"], ["connections an hour"]],
  ["a device that no worker can reach", { silent: 1 }, ["1 device can't be reached by a worker."], []],
  ["devices that no worker can reach", { silent: 2 }, ["2 devices can't be reached by a worker."], []],
  ["nothing measured", { measured: false }, ["no scan has ended here yet"], []],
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
  expect(text).toContain("This is a trial with 2 devices.");
  expect(text).toContain("tank, plug");
  expect(text).toContain("One ID in the trial's setting is no device's.");
  expect(text).toContain("nas was merged from several, and doesn't take part until old-part is in the trial's setting, too.");
  expect(text).not.toContain("PANOPTES_EVERY_PORT_ONLY");
});

const trial = { total: 1, first: [{ id: "a", name: "tank" }], unknown: 0, missing: [] };

test.each<[string, EveryPort["standstill"], RegExp]>([
  ["a device that everybody waits for", { whyNot: "range_not_scanned", because: { id: "tv", name: "tv-hall" } }, /Nothing scanned yet\. Waiting for tv-hall, which hasn't had its usual scan\./],
  ["the next scan", { whyNot: "", next: new Date(Date.now() + 6 * 3_600_000) }, /Nothing scanned yet\. The next part comes with a usual scan in 6 hours\./],
  ["a scan that's due now", { whyNot: "", next: new Date(Date.now() - 60_000) }, /The next part comes with a usual scan\./],
  ["the first scans", { whyNot: "" }, /Nothing scanned yet\. Each device gets one usual scan first\./],
  ["trouble since then", { whyNot: "shut_out", last: new Date(Date.now() - 2 * 86_400_000) }, /Nothing scanned since \w+day\. Several devices refuse everything from the worker\./],
  ["something new", { whyNot: "moon_phase" }, /Nothing scanned yet\. No device can be scanned right now\./],
])("says why nothing is scanned: %s", async (_, standstill, says) => {
  showing({ enabled: true, answered: true, standstill });
  expect(await page()).toMatch(says);
  expect(screen.getByRole("list", { name: "The parts of a round" }).className).toBe("week"); // nobody is at it
  const named = standstill?.because;
  if (named) expect(screen.getByRole("link", { name: named.name }).getAttribute("href")).toBe(`/device/${named.id}`);
});

test("says nothing of it while parts are scanned, or if it's off", async () => {
  showing({ enabled: true, answered: true });
  expect(await page()).not.toContain("Nothing scanned");
  expect(screen.getByRole("list", { name: "The parts of a round" }).className).toBe("week week--on");
});

test("can't be switched on while the setting has changed without a restart, and says what to do", async () => {
  const setEveryPort = vi.fn(async () => {});
  showing({ trial, settingDiffers: true }, { setEveryPort });
  const text = await page();
  expect(text).toContain("Restart all of Panoptes to switch this on.");
  const button = screen.getByRole<HTMLButtonElement>("button", { name: "Scan every port" });
  expect(button.disabled).toBe(true);
  expect(button.getAttribute("aria-describedby")!.split(" ").map((id) => document.getElementById(id)!.textContent).join()).toContain("Restart all of Panoptes to switch this on.");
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
