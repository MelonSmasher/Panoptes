import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import type { BlockCoverage, LastScan, Scan, Scans } from "../data/types";
import { renderSearch, strayImages } from "../testing";

const main = { id: "a1", name: "main" };
const hours = (n: number) => new Date(Date.now() + n * 3_600_000);
const last: LastScan = { finished: hours(-3), outcome: "complete", worker: { id: "w", name: "worker-office" }, left: [], silent: false, cancelled: false, stopped: 0 };
const usual = { off: false, everyHours: 0, allPorts: false };
const at = "/device/dev_02/services";

const answer = (...scans: Partial<Scan>[]): Scans => ({
  settings: usual,
  scans: scans.map((s) => ({ space: main, state: "planned", again: false, cancelled: false, ...s })),
  inPlace: [],
  busy: [],
  forNetworks: [],
  ownPorts: [],
});
const showing = (scans: Scans) => ({ scans: async () => scans });
const words = async () => within(await screen.findByRole("region", { name: "Scans" })).getByRole("status").textContent;

test.each<[Partial<Scan>, string]>([
  [{ last, due: hours(20.9) }, "Scanned 3 hours ago by worker-office. The next scan is in 21 hours."],
  [{ due: hours(-1) }, "Not scanned yet. It's in the queue."],
  [{ last: { ...last, outcome: "cut_short", worker: undefined }, due: hours(-1) }, "Scanned 3 hours ago, which didn't get to every port. It's in the queue."],
  [{ last: { ...last, outcome: "cancelled", cancelled: true }, due: hours(20.9) }, "The last scan was cancelled 3 hours ago. The next scan is in 21 hours."],
  [{ last: { ...last, cancelled: true }, due: hours(20.9) }, "Scanned 3 hours ago by worker-office. The next scan is in 21 hours."],
  [
    { last: { ...last, outcome: "cut_short", stopped: 1 }, due: hours(20.9) },
    "Scanned 3 hours ago by worker-office, until the device stopped answering. The next scan is in 21 hours.",
  ],
  [
    { last: { ...last, outcome: "cut_short", stopped: 3 }, due: hours(20.9) },
    "Scanned 3 hours ago by worker-office, until the device stopped answering. That's 3 scans in a row. The next scan is in 21 hours.",
  ],
  [{ last: { ...last, outcome: "refused" }, due: hours(-1) }, "The last scan was called off 3 hours ago, because its turn came too late. It's in the queue."],
  [
    { last: { ...last, outcome: "refused", left: [{ ip: "192.0.2.7", why: "forbidden" }] }, due: hours(0.1) },
    "worker-office was to scan it 3 hours ago, and connected to nothing. It left 192.0.2.7 alone, because its own settings keep it from there. The next scan is in 6 minutes.",
  ],
  [
    { last: { ...last, left: [{ ip: "192.0.2.7", why: "unreachable" }, { ip: "2001:db8::7", why: "too_far" }, { ip: "192.0.2.8", why: "unreachable" }] }, due: hours(20.9) },
    "Scanned 3 hours ago by worker-office. It left 192.0.2.7 and 192.0.2.8 alone, because its host has no route there. It left 2001:db8::7 alone, because it's on another network. The next scan is in 21 hours.",
  ],
  [
    { last: { ...last, silent: true }, due: hours(20.9) },
    "Scanned 3 hours ago by worker-office. Nothing answered. It may be asleep, or behind a firewall. The next scan is in 21 hours.",
  ],
  [
    { last, due: hours(20.9), notAsked: { why: "address", ip: "192.0.2.12" } },
    "Scanned 3 hours ago by worker-office. The next scan is in 21 hours. It isn't asked for its model, because its address 192.0.2.12 isn't scanned.",
  ],
  [
    { last, due: hours(20.9), notAsked: { why: "machine", ip: "" } },
    "Scanned 3 hours ago by worker-office. The next scan is in 21 hours. It isn't asked for its model, because it may be a machine or a medical device.",
  ],
  [
    { last, due: hours(20.9), notAsked: { why: "ports", ip: "" } },
    "Scanned 3 hours ago by worker-office. The next scan is in 21 hours. The next full scan asks for its model.",
  ],
  [{ due: hours(-1), notAsked: { why: "unclassified", ip: "" } }, "Not scanned yet. It's in the queue."],
  [{ last, state: "underway" }, "A worker is scanning it, or about to."],
  [{ last, state: "underway", again: true }, "A worker is scanning it, or about to. There's another scan after that."],
  [{ last, state: "underway", cancelled: true }, "The scan is cancelled, and stops within about a minute."],
  [{ last, state: "off" }, "Scanned 3 hours ago by worker-office. Scanning is turned off for this device."],
  [{ state: "no_address" }, "Not scanned yet. It can't be scanned right now, because it has no address of its own."],
  [{ state: "excluded" }, "Not scanned yet. It isn't scanned, because its addresses are excluded."],
  [{ state: "not_ours" }, "Not scanned yet. It isn't scanned, because its addresses are on the internet, and in none of your networks."],
  [{ state: "too_far" }, "Not scanned yet. It isn't scanned, because its addresses are on the internet, and the worker is on another network. If the network is yours, add it to your networks."],
  [
    { last, state: "unsettled" },
    "Scanned 3 hours ago by worker-office. It isn't scanned right now, because its address keeps changing hands between hosts.",
  ],
  [{ state: "visiting" }, "Not scanned yet. It isn't scanned, because it's in a network for visitors. Mark it as belonging here if it's no visitor."],
  [{ state: "range_off" }, "Not scanned yet. It isn't scanned, because that's turned off for the range it's in."],
  [
    { last: { ...last, outcome: "refused", left: [{ ip: "192.0.2.7", why: "guarded" }] }, due: hours(0.1) },
    "worker-office was to scan it 3 hours ago, and connected to nothing. It left 192.0.2.7 alone, because the firewall guard on its host doesn't let it there. The next scan is in 6 minutes.",
  ],
  [{ state: "no_worker" }, "Not scanned yet. It isn't scanned, because no worker is for the address space main."],
  [{ state: "no_worker_at_site", nobodyAt: { id: "s", name: "Harbor" } }, "Not scanned yet. It isn't scanned, because no worker is for its site Harbor."],
  [{ state: "no_worker_at_site" }, "Not scanned yet. Nobody scans it: its network is in no range."],
  [{ last, due: hours(-0.5), waitsFor: { worker: { id: "w", name: "worker-harbor" }, guard: true } }, "Scanned 3 hours ago by worker-office. It waits for worker-harbor, which waits for the firewall guard on its host."],
  [{ last, due: hours(-0.5), waitsFor: { worker: { id: "w", name: "worker-harbor" }, heard: hours(-2) } }, "Scanned 3 hours ago by worker-office. It waits for worker-harbor, which was last heard 2 hours ago."],
])("says how it stands: %j", async (scan, text) => {
  renderSearch(at, showing(answer(scan)));
  expect(await words()).toBe(text);
});

test("says which addresses aren't scanned, because they're at another site", async () => {
  renderSearch(at, showing(answer({ last, due: hours(20), elsewhere: [{ ip: "198.51.100.10", site: { id: "s", name: "Mill" } }] })));
  expect(await words()).toContain("198.51.100.10 at Mill isn't scanned, because the scans are only for what's at the other site.");
});

test("with several address spaces, each has its own scans", async () => {
  renderSearch(at, showing(answer({ state: "underway" }, { space: { id: "a2", name: "lab" }, state: "no_worker" })));
  expect(await words()).toBe("In main: A worker is scanning it, or about to.In lab: Not scanned yet. It isn't scanned, because no worker is for the address space lab.");
});

test("names from the network are only text", async () => {
  renderSearch(at, showing(answer({ state: "no_worker", space: { id: "a", name: "<b>x</b>\u202e" }, last: { ...last, worker: { id: "w", name: "<img src=x>" } } })));
  expect(await words()).toContain("<img src=x>");
  expect(document.querySelector("main b")).toBeNull();
  expect(strayImages()).toEqual([]);
  expect(document.body.textContent).not.toContain("\u202e");
});

test("members see how it stands, and can't change it", async () => {
  renderSearch(at, showing(answer({ state: "excluded" })), fakeAuth({ signedIn: { role: "member" } }));
  const scans = await screen.findByRole("region", { name: "Scans" });
  expect(scans.textContent).toContain("its addresses are excluded");
  expect(within(scans).queryByRole("button")).toBeNull();
  expect(within(scans).queryByRole("link", { name: "its addresses are excluded" })).toBeNull();
});

describe("administrators", () => {
  test("can have it scanned now, and see what was found once that's done", async () => {
    const user = userEvent.setup();
    const sample = createSampleApi();
    const device = vi.fn(sample.device);
    const scanNow = vi.fn(async () => {});
    let scans = answer({ last, due: hours(20) });
    renderSearch(at, { ...sample, device, scanNow, scans: async () => scans });
    const button = await screen.findByRole("button", { name: "Scan now" });
    scans = answer({ last, state: "underway" });
    const asked = device.mock.calls.length;
    await user.click(button);
    expect(scanNow).toHaveBeenCalledWith("dev_02");
    await screen.findByText(/A worker is scanning it/);
    expect(device.mock.calls.length).toBe(asked);
    scans = answer({ last: { ...last, finished: new Date() }, due: hours(24) });
    await screen.findByText(/Scanned/, {}, { timeout: 7000 });
    await waitFor(() => expect(device.mock.calls.length).toBeGreaterThan(asked));
  }, 10_000);

  test("can cancel a scan that's running or in the queue, and no other", async () => {
    const user = userEvent.setup();
    const cancelScan = vi.fn(async () => {});
    let scans = answer({ last, state: "underway" });
    renderSearch(at, { ...createSampleApi(), cancelScan, scans: async () => scans });
    const button = await screen.findByRole("button", { name: "Cancel the scan" });
    scans = answer({ last, state: "underway", cancelled: true });
    await user.click(button);
    expect(cancelScan).toHaveBeenCalledWith("dev_02");
    await screen.findByText(/The scan is cancelled/);
    expect(screen.queryByRole("button", { name: "Cancel the scan" })).toBeNull();
    expect(screen.getByRole("button", { name: "Scan now" })).toBeTruthy();
  });

  test.each<[string, Partial<Scan>, boolean]>([
    ["in the queue", { due: hours(-1) }, true],
    ["planned for later", { last, due: hours(20) }, false],
    ["cancelled already", { last, state: "underway", cancelled: true }, false],
    ["cancelled already, with another one after it", { last, state: "underway", cancelled: true, again: true }, true],
  ])("a scan that's %s", async (_, scan, can) => {
    renderSearch(at, { ...createSampleApi(), scans: async () => answer(scan) });
    await screen.findByRole("button", { name: "Scan now" });
    expect(screen.queryByRole("button", { name: "Cancel the scan" }) !== null).toBe(can);
  });

  test("are told why it can't be scanned", async () => {
    const user = userEvent.setup();
    const sample = createSampleApi();
    const [guest] = (await sample.search({ query: "aspace:guest", page: 1, pageSize: 1, facets: [] })).hits;
    renderSearch(`/device/${guest!.id}/services`);
    await user.click(await screen.findByRole("button", { name: "Scan now" }));
    expect((await screen.findByRole("alert")).textContent).toContain("There's no worker for guest");
  });

  test("can change how it's scanned, and switch it off", async () => {
    const user = userEvent.setup();
    const sample = createSampleApi();
    const updateScans = vi.fn(sample.updateScans);
    renderSearch(at, { ...sample, updateScans });
    await user.click(await screen.findByRole("button", { name: "Change how it's scanned" }));
    await user.selectOptions(screen.getByLabelText("How often"), "Every 6 hours");
    await user.click(screen.getByLabelText("Scan every port"));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Every TCP port is scanned.");
    expect(updateScans).toHaveBeenLastCalledWith("dev_02", { off: false, everyHours: 6, allPorts: true }, undefined);

    await user.click(screen.getByRole("button", { name: "Change how it's scanned" }));
    await user.click(screen.getByLabelText("Scan this device"));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Scanning is turned off for this device/);
    // The rest is kept for when it's switched on again.
    expect(updateScans).toHaveBeenLastCalledWith("dev_02", { off: true, everyHours: 6, allPorts: true }, undefined);
    expect(screen.queryByRole("button", { name: "Scan now" })).toBeNull();
  });

  test("keep an interval that isn't in the list", async () => {
    const user = userEvent.setup();
    const updateScans = vi.fn(async () => {});
    renderSearch(at, { ...showing({ ...answer({ due: hours(1) }), settings: { ...usual, everyHours: 30 } }), updateScans });
    await user.click(await screen.findByRole("button", { name: "Change how it's scanned" }));
    expect(screen.getByLabelText<HTMLSelectElement>("How often").selectedOptions[0]!.textContent).toBe("Every 30 hours");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(updateScans).toHaveBeenCalledWith("dev_02", { off: false, everyHours: 30, allPorts: false }, undefined));
  });
});

describe("scanning every port", () => {
  const ports: BlockCoverage = { enabled: true, triedPorts: 0, totalPorts: 65535, complete: false, unchecked: false, targetIp: "192.0.2.10", whyNot: "", mayAllow: false, manualRunning: false, udpAsked: 6 };
  const with_ = (blocks: Partial<BlockCoverage>) => showing(answer({ last, due: hours(20.9), blocks: { ...ports, ...blocks } }));
  const day = (date: Date) => new Intl.DateTimeFormat("en", { weekday: "long" }).format(date);

  test("shows nothing while it's off", async () => {
    renderSearch(at, with_({ enabled: false }));
    expect(await words()).toBe("Scanned 3 hours ago by worker-office. The next scan is in 21 hours.");
    expect(screen.queryByRole("button", { name: "Scan every port now" })).toBeNull();
  });

  test.each<[string, Partial<BlockCoverage>, string]>([
    ["nothing yet", {}, "Only the usual TCP ports have been scanned so far."],
    ["some", { triedPorts: 41000, estimatedDone: hours(72) }, `41,000 of 65,535 TCP ports have been scanned so far, all of them by about ${day(hours(72))}. That's at 192.0.2.10.`],
    ["some, at 250 a day", { triedPorts: 2500, estimatedDone: hours(24 * 252) }, "2,500 of 65,535 TCP ports have been scanned so far. That's at 192.0.2.10."],
    ["next to none", { triedPorts: 250, estimatedDone: hours(24 * 500) }, "250 of 65,535 TCP ports have been scanned so far. That's at 192.0.2.10."],
    ["all", { triedPorts: 65535, complete: true, lastRoundEnded: hours(-24) }, `All 65,535 TCP ports have been scanned, the last time by ${day(hours(-24))}. That's at 192.0.2.10.`],
    [
      "all, and nobody knows who answered",
      { triedPorts: 65535, complete: true, unchecked: true, lastRoundEnded: hours(-24) },
      `All 65,535 TCP ports have been scanned, the last time by ${day(hours(-24))}. That's at 192.0.2.10.No open port answered.`,
    ],
    ["under way", { triedPorts: 9362, manualRunning: true }, "Every TCP port is being scanned, 9,362 of 65,535 so far. That's at 192.0.2.10."],
    ["just begun", { manualRunning: true }, "Every TCP port is being scanned. That's at 192.0.2.10."],
    ["off after some", { triedPorts: 41000, whyNot: "machine" }, "Only the usual TCP ports are scanned here, because this may be a machine or a medical device. 41,000 of 65,535 had been scanned before that."],
  ])("says how far it got: %s", async (_, blocks, text) => {
    renderSearch(at, with_(blocks));
    expect(await words()).toBe(`Scanned 3 hours ago by worker-office. The next scan is in 21 hours.${text}Over UDP, 6 services were asked.`);
  });

  test("has a bar while some are left", async () => {
    renderSearch(at, with_({ triedPorts: 41000 }));
    const bar = await screen.findByRole("progressbar", { name: "TCP ports scanned" });
    expect([bar.getAttribute("aria-valuenow"), bar.getAttribute("aria-valuemax"), bar.getAttribute("aria-valuetext")]).toEqual(["41000", "65535", "41,000 of 65,535"]);
  });

  test("names the machine that keeps a range out of it, and what it's called is only text", async () => {
    renderSearch(at, with_({ whyNot: "range_controller", blocker: { id: "plc_1", name: "<img src=x>PLC-1\u202e" } }));
    expect(await words()).toMatch(/because <img src=x>PLC-1.* in the same range may be a machine or a medical device\./);
    expect(strayImages()).toEqual([]);
    expect(document.body.textContent).not.toContain("\u202e");
    expect(screen.getByRole("link", { name: /<img src=x>PLC-1/ }).getAttribute("href")).toBe("/device/plc_1");
  });

  test("names the device that it waits for", async () => {
    renderSearch(at, with_({ whyNot: "range_not_scanned", blocker: { id: "tv_1", name: "tv-hall" }, triedPorts: 0 }));
    expect(await words()).toContain("Every TCP port can be scanned once tv-hall has had a usual scan, or within a day.");
    expect(screen.getByRole("link", { name: "tv-hall" }).getAttribute("href")).toBe("/device/tv_1");
  });

  test.each(["old_worker", "machine", "printer", "range_controller", "stopped_answering", "harm_suspected", "paused", "range_off", "refusing", "shut_out", "not_in_trial", "range_not_scanned", "range_stopped", "takes_everything", "no_address", "something new"])(
    "says why not, in words that anybody knows: %s",
    async (whyNot) => {
      renderSearch(at, with_({ whyNot, triedPorts: 41000, unchecked: true }));
      const text = (await words())!;
      expect(text).toContain("41,000 of 65,535 had been scanned before that.");
      expect(text).not.toMatch(/block|coverage|sevenths|_/i);
      expect(text).not.toContain("192.0.2.10");
      expect(screen.queryByRole("button", { name: "Scan every port now" })).toBeNull();
      expect(screen.queryByRole("progressbar")).toBeNull();
    },
  );

  test("administrators can start it", async () => {
    const user = userEvent.setup();
    const scanAllPorts = vi.fn(async () => {});
    let scans = answer({ last, due: hours(20), blocks: ports });
    renderSearch(at, { ...createSampleApi(), scanAllPorts, scans: async () => scans });
    const button = await screen.findByRole("button", { name: "Scan every port now" });
    scans = answer({ last, state: "underway", blocks: { ...ports, manualRunning: true } });
    await user.click(button);
    expect(scanAllPorts).toHaveBeenCalledWith("dev_02");
    await screen.findByText(/Every TCP port is being scanned/);
    expect(screen.queryByRole("button", { name: "Scan every port now" })).toBeNull();
  });

  test("administrators can allow it again, once they know what can happen", async () => {
    const user = userEvent.setup();
    const allowAllPorts = vi.fn(async () => {});
    let scans = answer({ last, due: hours(20), blocks: { ...ports, whyNot: "harm_suspected", mayAllow: true } });
    renderSearch(at, { ...createSampleApi(), allowAllPorts, scans: async () => scans });
    await user.click(await screen.findByRole("button", { name: "Allow scanning every port again" }));
    expect(allowAllPorts).not.toHaveBeenCalled();
    const panel = screen.getByRole("group", { name: "Allow scanning every port again" });
    expect(panel.textContent).toContain("switched off and on by hand");
    scans = answer({ last, due: hours(20), blocks: ports });
    await user.click(within(panel).getByRole("button", { name: "Allow scanning every port again" }));
    expect(allowAllPorts).toHaveBeenCalledWith("dev_02");
    await screen.findByText("Every port may be scanned again.");
    expect(screen.queryByRole("button", { name: "Allow scanning every port again" })).toBeNull();
    expect(screen.getByRole("button", { name: "Scan every port now" })).toBeTruthy();
  });

  test("only says that it stopped answering if it did", async () => {
    const user = userEvent.setup();
    renderSearch(at, with_({ whyNot: "takes_everything", mayAllow: true }));
    await user.click(await screen.findByRole("button", { name: "Allow scanning every port again" }));
    const panel = screen.getByRole("group", { name: "Allow scanning every port again" });
    expect(panel.textContent).not.toContain("stopped answering");
  });

  test.each(["refusing", "shut_out"])("doesn't say that it stopped answering while it refuses: %s", async (whyNot) => {
    renderSearch(at, with_({ whyNot }));
    expect(await words()).toMatch(/refuses? /);
    expect(await words()).not.toContain("stopped answering");
  });

  test("a device that isn't on trial keeps the old choice", async () => {
    const user = userEvent.setup();
    renderSearch(at, { ...createSampleApi(), ...showing({ ...answer({ last, due: hours(20), blocks: { ...ports, whyNot: "not_in_trial" } }), settings: { ...usual, allPorts: true } }) });
    await user.click(await screen.findByRole("button", { name: "Change how it's scanned" }));
    expect(screen.getByLabelText<HTMLInputElement>("Scan every port").checked).toBe(true);
  });

  test("there's no such button where nobody can change it", async () => {
    renderSearch(at, with_({ whyNot: "machine" }));
    await screen.findByRole("button", { name: "Scan now" });
    expect(screen.queryByRole("button", { name: "Allow scanning every port again" })).toBeNull();
  });

  test("members read who can allow it, and have no buttons", async () => {
    renderSearch(at, with_({ whyNot: "harm_suspected", mayAllow: true }), fakeAuth({ signedIn: { role: "member" } }));
    expect(await words()).toContain("An administrator can allow it again.");
    expect(within(screen.getByRole("region", { name: "Scans" })).queryByRole("button")).toBeNull();
  });

  test("hides the old choice without clearing it when a scan interval changes", async () => {
    const user = userEvent.setup();
    const updateScans = vi.fn(async () => {});
    renderSearch(at, { ...createSampleApi(), ...showing({ ...answer({ last, due: hours(20), blocks: ports }), settings: { ...usual, allPorts: true } }), updateScans });
    await user.click(await screen.findByRole("button", { name: "Change how it's scanned" }));
    expect(screen.queryByLabelText("Scan every port")).toBeNull();
    expect(await words()).not.toContain("Every TCP port is scanned");
    await user.selectOptions(screen.getByLabelText("How often"), "Every 6 hours");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(updateScans).toHaveBeenCalledWith("dev_02", { ...usual, everyHours: 6, allPorts: true }, undefined));
  });

  test("shows what was found as it goes on, before the scan ends", async () => {
    const sample = createSampleApi();
    const device = vi.fn(sample.device);
    let scans = answer({ last, blocks: { ...ports, manualRunning: true, triedPorts: 9362 } });
    renderSearch(at, { ...sample, device, scans: async () => scans });
    await screen.findByText(/9,362 of/);
    const asked = device.mock.calls.length;
    scans = answer({ last, blocks: { ...ports, manualRunning: true, triedPorts: 18724 } });
    await screen.findByText(/18,724 of/, {}, { timeout: 7000 });
    await waitFor(() => expect(device.mock.calls.length).toBeGreaterThan(asked));
  }, 10_000);
});

test("the open scan form stays on the original address while the device merges", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  let merged = false;
  const device = async () => ({ ...(await sample.device("dev_02")), id: merged ? "dev_merged" : "dev_02" });
  const scans = vi.fn(async (id: string) => id === "dev_02" ? answer({}) : new Promise<Scans>(() => {}));
  const updateScans = vi.fn(async () => {});
  const page = renderSearch(at, { device, scans, updateScans });
  await user.click(await screen.findByRole("button", { name: "Change how it's scanned" }));
  await user.selectOptions(screen.getByLabelText("How often"), "Every 6 hours");
  merged = true;
  await page.refresh();
  expect(scans.mock.calls.map(([id]) => id)).not.toContain("dev_merged");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(updateScans).toHaveBeenCalledWith("dev_02", { ...usual, everyHours: 6 }, undefined));
});
