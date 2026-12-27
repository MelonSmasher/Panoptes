import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { PortScan, Range } from "../data/types";
import { renderSettings } from "../testing";

const row = async (cidr: string, eye: string) => {
  await screen.findAllByRole("heading", { name: cidr });
  return screen.getAllByRole("listitem").find((li) => li.querySelector("h2")?.textContent === cidr && li.textContent!.includes(eye))!;
};

function setUp() {
  const sample = createSampleSettings();
  const createRange = vi.fn(sample.createRange);
  const updateRange = vi.fn(sample.updateRange);
  return { api: { ...sample, createRange, updateRange }, createRange, updateRange };
}

describe("the list", () => {
  test("says how each range is scanned, and how the last sweep went", async () => {
    renderSettings("/settings/ranges");
    const office = await row("192.0.2.0/24", "eye-office");
    expect(office.textContent).toContain("eye-office is on it with vlan10. It's swept every 30 minutes.");
    expect(office.textContent).toContain("Last swept 11 minutes ago.");
    const routed = await row("203.0.113.0/25", "eye-warehouse");
    expect(routed.textContent).toContain("eye-warehouse reaches it through a router.");
    expect(routed.textContent).toContain("The sweep 8 minutes ago doesn't count: the anchor 203.0.113.1 didn't answer. The last good one was 2 days ago.");
    expect((await row("2001:db8:10::/64", "eye-office")).textContent).toContain("Hosts are asked to answer every 30 minutes.");
  });

  test("says once what the ranges have in common, and for each if they don't", async () => {
    const sample = createSampleSettings();
    const show = async (edit: (r: Range, n: number) => Range) => {
      cleanup();
      const network = await sample.network();
      renderSettings("/settings/ranges", { api: { network: async () => ({ ...network, ranges: network.ranges.filter((r) => r.settings.reach.kind === "attached" && !r.settings.cidr.includes(":")).map(edit) }) } });
      await screen.findAllByText(/is on it with/);
      return document.querySelector("main")!.textContent!;
    };
    const checked = (minutes: (n: number) => number, sweepMinutes = 30) => (r: Range, n: number): Range =>
      r.settings.reach.kind === "attached" ? { ...r, settings: { ...r.settings, reach: { ...r.settings.reach, sweepMinutes, refreshMinutes: minutes(n) } } } : r;
    const known = (text: string) => text.match(/Known devices are checked [^.]*\./g);
    expect(known(await show(checked(() => 5)))).toEqual(["Known devices are checked every 5 minutes."]);
    expect(known(await show(checked((n) => (n === 0 ? 15 : 5))))).toEqual(["Known devices are checked every 15 minutes.", ...Array(3).fill("Known devices are checked every 5 minutes.")]);
    // Whoever turned it off in one of them reads nothing that isn't so.
    expect(known(await show(checked((n) => (n === 0 ? 0 : 5))))).toHaveLength(3);
    // It mustn't look as if the eye only listens.
    expect(await show(checked(() => 5, 0))).not.toContain("only listens");
    const by = (worker: (n: number) => string) => (r: Range, n: number): Range => ({ ...r, scans: { state: "scanned", worker: { id: worker(n), name: worker(n) } } });
    expect(await show(by(() => "w1"))).toContain("w1 port-scans the devices in all of these ranges.");
    expect((await show(by((n) => `w${n}`))).match(/w\d port-scans the devices there\./g)).toHaveLength(4);
  });

  test("says whether its devices are port-scanned, and what to do if they aren't", async () => {
    renderSettings("/settings/ranges");
    expect((await screen.findByText(/port-scans the devices in/)).textContent).toContain("worker-office port-scans the devices in 3 of these 6 ranges.");
    expect((await row("198.51.100.0/24", "eye-warehouse")).textContent).not.toContain("port-scan");
    const guest = await row("203.0.113.0/24", "eye-office");
    expect(guest.textContent).toContain("Nobody port-scans the devices there, because no worker is for this address space.");
    expect(within(guest).getByRole("link", { name: "Go to the workers" }).getAttribute("href")).toBe("/settings/workers");
    expect((await row("192.0.2.0/24", "eye-lab")).textContent).toContain("because worker-lab is offline");
    // The guard's file is in root's hands, so this is what somebody has to do on that host.
    const guarded = await row("203.0.113.0/25", "eye-warehouse");
    expect(guarded.textContent).toContain("worker-office can't port-scan the devices there: the firewall guard on panoptes-office doesn't let it in.");
    expect(within(guarded).getByRole("group", { name: "The command that lets it in" }).querySelector("code")!.textContent).toBe("sudo panoptes-hostguard allow --network 203.0.113.0/25");
  });

  test.each<[PortScan, RegExp]>([
    [{ state: "off" }, /aren't port-scanned, because somebody switched it off/],
    [{ state: "excluded" }, /aren't port-scanned, because all of it is excluded/],
    [{ state: "partly", worker: { id: "w", name: "w1" }, change: { kind: "worker_vlan", host: "", interface: "vlan30", network: "192.0.2.0/24", canAllow: true } }, /w1 only port-scans the devices in a part of it: the firewall guard on its host doesn't let it in everywhere\..*Run this on that host:sudo panoptes-hostguard allow --network 192\.0\.2\.0\/24/],
    [{ state: "guarded", change: { kind: "worker_vlan", host: "<b>x</b>", interface: "vlan30", network: "192.0.2.0/24", canAllow: false, addresses: { agent: "192.0.2.10:8444", nats: ["192.0.2.10:4222"] } } }, /The worker can't port-scan.* on <b>x<\/b> doesn't let it in\..*sudo \.\/install\.sh && sudo panoptes-hostguard allow --network 192\.0\.2\.0\/24 \\\n {2}--agent 192\.0\.2\.10:8444 \\\n {2}--nats 192\.0\.2\.10:4222/s],
  ])("%j", async (scans, says) => {
    const network = await createSampleSettings().network();
    renderSettings("/settings/ranges", { api: { network: async () => ({ ...network, ranges: [{ ...network.ranges[0]!, scans }] }) } });
    expect((await row("192.0.2.0/24", "eye-office")).textContent).toMatch(says);
  });

  test("only says that the eye just listens if it asks nothing", async () => {
    const network = await createSampleSettings().network();
    const range = network.ranges.find((r) => r.settings.cidr === "192.0.2.0/24")!;
    const never = { sweepMinutes: 0, refreshMinutes: 0, ipv6ProbeMinutes: 0, neighborTableMinutes: 0, askMinutes: 0 };
    const said = async (cidr: string, reach: object) => {
      const changed = { ...range, settings: { ...range.settings, cidr, reach: { ...range.settings.reach, ...never, ...reach } as typeof range.settings.reach } };
      renderSettings("/settings/ranges", { api: { network: async () => ({ ...network, ranges: [changed] }) } });
      const text = (await row(cidr, "eye-office")).textContent!;
      cleanup();
      return text;
    };
    for (const cidr of ["192.0.2.0/24", "2001:db8:10::/64"]) {
      expect(await said(cidr, {})).toContain("The eye only listens there.");
      expect(await said(cidr, { listen: [] })).toContain("Nothing is sent there.");
      expect(await said(cidr, { askMinutes: 15 })).toContain("The eye asks for services and names every 15 minutes.");
      expect(await said(cidr, { askMinutes: 15, listen: ["arp"] })).toContain("The eye only listens there.");
    }
    expect(await said("192.0.2.0/24", { ipv6ProbeMinutes: 30 })).toContain("IPv6 hosts are asked to answer every 30 minutes.");
  });

  test("says when the eye can't scan it", async () => {
    const sample = createSampleSettings();
    await sample.revokeEye("eye_eye-office");
    renderSettings("/settings/ranges", { api: sample });
    await waitFor(async () => expect((await row("192.0.2.0/24", "eye-lab")).textContent).toContain("Nothing scans it now, because eye-lab is offline."));
    expect((await row("192.0.2.0/24", "eye-office")).textContent).toContain("Nothing scans it now, because eye-office is revoked.");
    expect((await row("198.51.100.0/24", "eye-warehouse")).textContent).not.toContain("Nothing scans it");
  });

  test("a network leads to the devices in it", async () => {
    renderSettings("/settings/ranges");
    const link = within(await row("198.51.100.0/24", "eye-warehouse")).getByRole("link", { name: "198.51.100.0/24" });
    expect(link.getAttribute("href")).toBe("/?q=net%3A198.51.100.0%2F24");
  });

  test("warns about something that answers for every address", async () => {
    const sample = createSampleSettings();
    const network = await sample.network();
    network.ranges = [{ ...network.ranges[0]!, lastSweep: { finished: new Date(), blanketResponder: true } }];
    renderSettings("/settings/ranges", { api: { network: async () => network } });
    await screen.findByText(/^Something there answers for every address/);
  });

  test("scans right away when asked", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/ranges");
    await user.click(await screen.findByRole("button", { name: "Scan now 198.51.100.0/24" }));
    await screen.findByText("eye-warehouse is scanning 198.51.100.0/24.");
  });
});

describe("adding a range", () => {
  test("starts with the eye from the link, and with the server's defaults", async () => {
    const user = userEvent.setup();
    const { api, createRange } = setUp();
    renderSettings("/settings/ranges/add?eye=eye_eye-office", { api });
    expect((await screen.findByLabelText<HTMLSelectElement>("Eye")).value).toBe("eye_eye-office");
    expect(document.activeElement).toBe(screen.getByLabelText("Network"));
    await user.type(screen.getByLabelText("Network"), "198.51.100.0/25");
    await screen.findByText(/This host has/);
    await user.type(screen.getByLabelText("The host's interface on it"), "vlan40");
    await user.selectOptions(screen.getByLabelText("Address space"), "guest");
    await user.click(screen.getByRole("button", { name: "Add the range" }));
    await screen.findByText(/^eye-office starts to scan 198\.51\.100\.0\/25/);
    expect(createRange).toHaveBeenCalledWith({
      eyeId: "eye_eye-office",
      cidr: "198.51.100.0/25",
      siteId: "",
      spaceId: "aspace_guest",
      reach: expect.objectContaining({ kind: "attached", interface: "vlan40", sweepMinutes: 30, refreshMinutes: 5, askMinutes: 15 }),
      reverseDns: true,
      resolvers: [],
      packetsPerSecond: 0,
      portScan: true,
    });
  });

  test("a network behind a router needs an address that answers", async () => {
    const user = userEvent.setup();
    const { api, createRange } = setUp();
    renderSettings("/settings/ranges/add?eye=eye_eye-warehouse", { api });
    await user.type(await screen.findByLabelText("Network"), "203.0.113.128/25");
    await user.click(screen.getByLabelText("Through a router"));
    expect(screen.queryByLabelText("The host's interface on it")).toBeNull();
    await user.type(screen.getByLabelText("An address that always answers"), "203.0.113.129");
    const ports = screen.getByLabelText("Ports to try");
    await user.clear(ports);
    await user.type(ports, "22 443,8443");
    await user.selectOptions(screen.getByLabelText("Sweep every address"), "Every hour");
    await user.click(screen.getByRole("button", { name: "Add the range" }));
    await waitFor(() => expect(createRange).toHaveBeenCalled());
    expect(createRange.mock.calls[0]![0].reach).toEqual({ kind: "routed", anchor: "203.0.113.129", sweepMinutes: 60, tcpPorts: [22, 443, 8443] });
  });

  test("says how long a sweep takes before it's saved, or what's in the way", async () => {
    const user = userEvent.setup();
    const { api, createRange } = setUp();
    renderSettings("/settings/ranges/add?eye=eye_eye-office", { api });
    const network = await screen.findByLabelText("Network");
    await user.type(network, "198.51.100.0/22");
    await user.type(screen.getByLabelText("The host's interface on it"), "vlan40");
    await user.selectOptions(screen.getByLabelText("Address space"), "guest");
    await screen.findByText("A sweep takes up to 11 seconds.");
    await user.selectOptions(screen.getByLabelText("Address space"), "main");
    await screen.findByText("It overlaps 198.51.100.0/24, which eye-warehouse collects from.");
    // It's only a check: nothing was saved, and nothing is wrong yet.
    expect(createRange).not.toHaveBeenCalled();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  test("says so if never won't hold, because of another range on the same interface", async () => {
    const user = userEvent.setup();
    const network = await createSampleSettings().network();
    const office = network.ranges.find((r) => r.settings.cidr === "192.0.2.0/24" && r.eye.name === "eye-office")!;
    const other = (id: string, cidr: string, change: object, eyeId = office.settings.eyeId) => ({
      ...office,
      id,
      settings: { ...office.settings, eyeId, cidr, reach: { ...office.settings.reach, askMinutes: 15, ipv6ProbeMinutes: 0, ...change } as typeof office.settings.reach },
    });
    const ranges = [
      other(office.id, "192.0.2.0/24", { ipv6ProbeMinutes: 30 }),
      other("r2", "198.51.100.0/25", {}),
      other("r3", "198.51.100.128/25", { interface: "vlan99" }),
      other("r4", "203.0.113.0/25", { ipv6ProbeMinutes: 30 }, "eye_eye-lab"),
    ];
    renderSettings("/settings/ranges", { api: { network: async () => ({ ...network, ranges }) } });
    await user.click(await screen.findByRole("button", { name: "Edit 192.0.2.0/24" }));
    const ask = await screen.findByLabelText("Ask for services and names");
    const said = () => document.getElementById(ask.getAttribute("aria-describedby") ?? "")?.textContent;
    expect(said()).toBeUndefined();
    await user.selectOptions(ask, "Never");
    expect(said()).toBe("198.51.100.0/25 on the same interface still asks, so the eye does too.");
    await user.selectOptions(ask, "Every hour");
    expect(said()).toBeUndefined();
    // Nobody else asks for IPv6 hosts on that interface.
    const six = screen.getByLabelText("Ask IPv6 hosts to answer");
    await user.selectOptions(six, "Never");
    expect(six.getAttribute("aria-describedby")).toBeNull();
    // On another interface, there's another range.
    await user.selectOptions(ask, "Never");
    const name = screen.getByLabelText("The host's interface on it");
    await user.clear(name);
    await user.type(name, "vlan99");
    expect(said()).toMatch(/^198\.51\.100\.128\/25 on the same interface still asks/);
  });

  test("says before it's saved whether the devices are scanned, and what the eye's guard lacks", async () => {
    const user = userEvent.setup();
    const { api, createRange } = setUp();
    renderSettings("/settings/ranges/add?eye=eye_eye-warehouse", { api });
    const form = (await screen.findByLabelText("Network")).closest("form")!;
    await user.type(screen.getByLabelText("Network"), "198.51.101.0/24");
    await user.type(screen.getByLabelText("The host's interface on it"), "eth0.31");
    await waitFor(() => expect(form.textContent).toContain("eye-warehouse collects nothing there: the firewall guard on its host doesn't know eth0.31."));
    expect(within(form).getByRole("group", { name: "The command that lets it in" }).textContent).toContain("sudo panoptes-hostguard allow --interface eth0.31");
    expect(form.textContent).toContain("worker-office port-scans the devices there.");
    await user.click(screen.getByLabelText("Port-scan the devices here"));
    await waitFor(() => expect(form.textContent).toContain("because somebody switched it off"));
    await user.click(screen.getByRole("button", { name: "Add the range" }));
    await waitFor(() => expect(createRange).toHaveBeenCalledWith(expect.objectContaining({ cidr: "198.51.101.0/24", portScan: false })));
  });

  test("a range isn't in its own way", async () => {
    const user = userEvent.setup();
    const sample = createSampleSettings();
    const checkRange = vi.fn(sample.checkRange);
    renderSettings("/settings/ranges", { api: { ...sample, checkRange } });
    await user.click(await screen.findByRole("button", { name: "Edit 198.51.100.0/24" }));
    await user.selectOptions(await screen.findByLabelText("Sweep every address"), "Every day");
    await screen.findByText(/^A sweep takes up to 3 seconds/);
    expect(checkRange.mock.lastCall!.slice(0, 2)).toEqual([expect.objectContaining({ cidr: "198.51.100.0/24" }), "range_warehouse"]);
  });

  test("what isn't a port is pointed out", async () => {
    const user = userEvent.setup();
    const { api, createRange } = setUp();
    renderSettings("/settings/ranges/add?eye=eye_eye-warehouse", { api });
    await user.type(await screen.findByLabelText("Network"), "203.0.113.128/25");
    await user.click(screen.getByLabelText("Through a router"));
    await user.type(screen.getByLabelText("An address that always answers"), "203.0.113.129");
    await user.type(screen.getByLabelText("Ports to try"), ", 70000");
    await user.click(screen.getByRole("button", { name: "Add the range" }));
    expect((await screen.findByRole("alert")).textContent).toContain("“70000” isn't a port.");
    expect(createRange).not.toHaveBeenCalled();
  });

  test("the server's objections are shown in its words, and nothing typed is lost", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/ranges/add?eye=eye_eye-office");
    await user.type(await screen.findByLabelText("Network"), "192.0.2.128/25");
    await user.type(screen.getByLabelText("The host's interface on it"), "vlan10{Enter}");
    expect((await screen.findByRole("alert")).textContent).toBe("It overlaps 192.0.2.0/24, which eye-office collects from.");
    expect(screen.getByLabelText<HTMLInputElement>("Network").value).toBe("192.0.2.128/25");
  });

  test("without an eye, it leads to adding one", async () => {
    renderSettings("/settings/ranges/add", { api: createSampleSettings({ empty: true }) });
    expect((await screen.findByRole("link", { name: "Add an eye" })).getAttribute("href")).toBe("/settings/eyes/add");
  });
});

test("editing keeps what isn't changed", async () => {
  const user = userEvent.setup();
  const { api, updateRange } = setUp();
  const { ranges } = await api.network();
  const guest = ranges.find((r) => r.space.name === "guest")!;
  renderSettings("/settings/ranges", { api });
  await user.click(await screen.findByRole("button", { name: "Edit 203.0.113.0/24" }));
  expect((await screen.findByLabelText<HTMLSelectElement>("Sweep every address")).value).toBe("60");
  await user.click(screen.getByLabelText("mDNS"));
  await user.click(screen.getByRole("button", { name: "Save the range" }));
  await screen.findByText(/^Saved 203\.0\.113\.0\/24/);
  expect(updateRange).toHaveBeenCalledWith(guest.id, {
    ...guest.settings,
    reach: { ...guest.settings.reach, listen: ["arp", "dhcp", "mdns"] },
  }, undefined);
});

test.each([["its eye", ["eye_eye-warehouse"]], ["every eye", undefined]])("a range that somebody is changing stays, and stays its eye's, when %s is revoked", async (_, only) => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let revoked = false;
  const eyes = vi.fn(async () => (await sample.eyes()).map((e) => (revoked && (only ?? [e.id]).includes(e.id) ? { ...e, state: "revoked" as const, revoked: new Date() } : e)));
  const updateRange = vi.fn((..._given: Parameters<typeof sample.updateRange>) => Promise.reject(new ConnectError("somebody has changed this since you opened it", Code.Aborted)));
  renderSettings("/settings/ranges", { api: { ...sample, eyes, updateRange } });
  await user.click(await screen.findByRole("button", { name: "Edit 198.51.100.0/24" }));
  const network = await screen.findByLabelText<HTMLInputElement>("Network");
  await user.clear(network);
  await user.type(network, "198.51.100.0/25");
  revoked = true;
  const before = eyes.mock.calls.length;
  // It's refused, and the page reads everything again.
  await user.click(screen.getByRole("button", { name: "Save the range" }));
  await waitFor(() => expect(eyes.mock.calls.length).toBeGreaterThan(before));
  await user.click(await screen.findByRole("button", { name: "Save mine anyway" }));
  await waitFor(() => expect(updateRange).toHaveBeenCalledTimes(2));
  expect([network.isConnected, network.value]).toEqual([true, "198.51.100.0/25"]);
  expect(screen.getByLabelText<HTMLSelectElement>("Eye").value).toBe("eye_eye-warehouse");
  expect(updateRange.mock.calls[1]![1].eyeId).toBe("eye_eye-warehouse");
});

test("deleting a range says what happens to its devices", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/ranges");
  await user.click(await screen.findByRole("button", { name: "Delete 2001:db8:10::/64" }));
  expect(screen.getByText(/the devices found there stay\.$/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Delete the range" }));
  await screen.findByText("2001:db8:10::/64 isn't scanned any more.");
  expect(screen.queryByRole("heading", { name: "2001:db8:10::/64" })).toBeNull();
});

test("public networks have to be declared, and stay while a range needs them", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/ranges");
  await user.click(await screen.findByRole("button", { name: "Remove 203.0.113.0/24" }));
  await user.click(screen.getByRole("button", { name: "Remove the network" }));
  expect((await screen.findByRole("alert")).textContent).toBe("A range is in it. Delete that first.");

  await user.click(screen.getByRole("button", { name: "Add a network" }));
  await user.type(screen.getByLabelText("Network"), "198.51.100.0/24");
  await user.type(screen.getByLabelText("Note"), "Ours{Enter}");
  await screen.findByText("198.51.100.0/24 counts as yours now.");
});

test("addresses that only a router could say more about are counted, and listed when asked for", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/ranges");
  const summary = await screen.findByText(/addresses are waiting for/, { selector: "summary" });
  expect(summary.textContent).toBe("4 addresses are waiting for sw-warehouse");
  await user.click(summary);
  const table = await screen.findByRole("table", { name: "Addresses that are waiting" });
  expect(table.textContent).toContain("203.0.113.17");
  // It's in the entry of the range that they're in.
  expect(table.closest("li")!.textContent).toContain("203.0.113.0/25");
  expect(screen.getAllByText(/waiting for/, { selector: "summary" })).toHaveLength(1);
});

describe("networks that routers know", () => {
  const part = async () => within((await screen.findByRole("heading", { level: 2, name: "Networks your routers know" })).closest("section")!);
  const offer = async (cidr: string) => within((await (await part()).findByRole("heading", { level: 3, name: new RegExp(`^${cidr}`) })).closest("li")!);

  test("are listed with what's known of them, and nothing is added by itself", async () => {
    const { api, createRange } = setUp();
    renderSettings("/settings/ranges", { api });
    const more = await screen.findByText(/^Your routers know 3 networks that nobody looks at\./);
    expect(within(more).getByRole("link", { name: "Look at them" }).getAttribute("href")).toBe("#known-networks");
    const cameras = await offer("10.0.20.0/24");
    expect(cameras.getByText("Cameras, VLAN 20").closest("p")!.textContent).toBe("Cameras, VLAN 20 on gw-office. 256 addresses.");
    expect(cameras.getByRole("checkbox", { name: "Add 10.0.20.0/24" })).toHaveProperty("checked", true);
    // The guard's lines name the host's own interface.
    expect(cameras.getByText("A host has to let the eye in first").parentElement!.textContent).toContain("sudo panoptes-hostguard allow --interface vlan20");
    const landlord = await offer("10.0.64.0/28");
    expect(landlord.getByRole("checkbox")).toHaveProperty("checked", false);
    landlord.getByText(/often a line to somebody else/);
    (await part()).getByText(/^10\.0\.99\.0\/24 isn't offered, because a router reaches the internet through it\./);
    (await part()).getByText("That sends something to each of 512 addresses. A worker port-scans the devices that turn up.");
    expect(createRange).not.toHaveBeenCalled();
  });

  test("what's ticked is added as it was shown, and nothing else", async () => {
    const user = userEvent.setup();
    const { api, createRange } = setUp();
    renderSettings("/settings/ranges", { api });
    await user.click((await offer("10.0.20.0/24")).getByRole("checkbox"));
    await user.click((await offer("10.0.64.0/28")).getByRole("checkbox"));
    const shown = (await api.rangeOffers()).offers.filter((o) => ["10.0.30.0/24", "10.0.64.0/28"].includes(o.settings.cidr)).map((o) => [o.settings]);
    await user.click((await part()).getByRole("button", { name: "Add 2 networks" }));
    await screen.findByText("Added 10.0.30.0/24 and 10.0.64.0/28. eye-office will look there within seconds.");
    expect(createRange.mock.calls).toEqual(shown);
    await row("10.0.30.0/24", "eye-office");
    await waitFor(async () => expect((await part()).queryAllByRole("checkbox")).toHaveLength(1));
    // The one that's left isn't ticked, so there's nothing to press.
    expect((await part()).getByRole("button", { name: "Tick a network to add it" })).toHaveProperty("disabled", true);
  });

  test("one that's refused says why, and the others are added", async () => {
    const user = userEvent.setup();
    const { api, createRange } = setUp();
    createRange.mockImplementationOnce(async () => {
      throw new ConnectError("it overlaps 10.0.20.0/25, which eye-barn collects from", Code.InvalidArgument);
    });
    renderSettings("/settings/ranges", { api });
    await user.click((await part()).getByRole("button", { name: "Add 2 networks" }));
    await screen.findByText("Added 10.0.30.0/24. eye-office will look there within seconds.");
    expect((await offer("10.0.20.0/24")).getByRole("alert").textContent).toMatch(/^10\.0\.20\.0\/24 wasn't added: .*it overlaps 10\.0\.20\.0\/25/i);
  });

  test("one can be changed first, and starts with what was offered", async () => {
    const user = userEvent.setup();
    const { api, createRange } = setUp();
    renderSettings("/settings/ranges", { api });
    const cameras = await offer("10.0.20.0/24");
    await user.click(cameras.getByRole("button", { name: "Change first 10.0.20.0/24" }));
    expect((await cameras.findByLabelText<HTMLInputElement>("The host's interface on it")).value).toBe("vlan20");
    // The eye's site, and not just the first in the list.
    expect(cameras.getByLabelText<HTMLSelectElement>("Devices found there are at").value).toBe("");
    await user.click(cameras.getByLabelText("Port-scan the devices here"));
    await user.click(cameras.getByRole("button", { name: "Add the range" }));
    await screen.findByText(/^eye-office starts to scan 10\.0\.20\.0\/24/);
    expect(createRange).toHaveBeenCalledWith(expect.objectContaining({ cidr: "10.0.20.0/24", siteId: "", portScan: false, reach: expect.objectContaining({ kind: "attached", interface: "vlan20" }) }));
  });

  test("one that nobody wants goes, and can come back", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/ranges");
    await user.click((await offer("10.0.30.0/24")).getByRole("button", { name: "Dismiss 10.0.30.0/24" }));
    await screen.findByText("10.0.30.0/24 isn't offered any more.");
    await screen.findByText(/^Your routers know 2 networks/);
    const known = await part();
    await user.click(known.getByText("Dismissed (2)"));
    await user.click(known.getByRole("button", { name: "Restore 10.0.77.0/24" }));
    await screen.findByText(/^Your routers know 3 networks/);
  });

  test("what a router says is only text", async () => {
    const [one] = (await createSampleSettings().rangeOffers()).offers;
    renderSettings("/settings/ranges", { api: { rangeOffers: async () => ({ provider: [], offers: [{ ...one!, alias: "<img src=x>\u202e", doubts: ["provider", "unknown"], chosen: false }] }) } });
    const entry = await offer("10.0.20.0/24");
    entry.getByText(/<img src=x>/);
    expect(document.querySelector("img")).toBeNull();
    entry.getByText(/^It may lead to your internet provider: gw-office/);
    entry.getByText(/too old to know/);
  });

  test("without any, nothing is said", async () => {
    renderSettings("/settings/ranges", { api: { rangeOffers: async () => ({ offers: [], provider: [] }) } });
    await row("192.0.2.0/24", "eye-office");
    expect(screen.queryByText(/routers know/)).toBeNull();
  });
});
