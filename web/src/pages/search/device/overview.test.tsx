import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import type { DayState } from "../data/occupancy";
import type { Device, Service } from "../data/types";
import type { DeviceVulnerabilities } from "../data/vulnerabilities";
import { renderSearch } from "../testing";
import { gapOf, runsOf, withoutLookers } from "./Days";
import { sizeFor } from "./Name";
import { exploitedPorts, wrongWith } from "./wrong";

const tank = await createSampleApi().device("dev_02");
const bench = await createSampleApi().device("dev_0e");
const show = (device: Partial<Device>) => renderSearch("/device/dev_02", { device: async () => ({ ...tank, ...device }) });
const silent = (port: number): Service => ({ ...tank.services[0]!, key: `s${port}`, port, protocol: "", source: "active", data: "", fields: [], product: undefined, version: undefined, page: undefined, certificate: undefined, screenshot: undefined, noLogin: false });

test("a name is as large as there's room for, and never smaller than a phone's", () => {
  expect(["nas", "warehouse-door-2", "warehouse-reception-printer", "warehouse-reception-label-printer-02.building-seven.example.com"].map((name) => sizeFor(name, 1000))).toEqual([104, 72, 48, 34]);
  expect(sizeFor("nas", 300)).toBe(104);
  expect(sizeFor("warehouse-door-2", 200)).toBe(34);
  // A hidden character is written out, and takes room.
  expect(sizeFor("\u202e".repeat(9), 1000)).toBeLessThan(sizeFor("x".repeat(9), 1000));
});

describe("the days", () => {
  const days = (text: string): DayState[] => [...text].map((c) => (({ s: "seen", n: "not_seen", u: "unknown" }) as const)[c as "s" | "n" | "u"]);
  const gap = (text: string) => gapOf({ from: "2026-09-24", days: days(text) });

  test("in a row are one block", () => {
    expect(runsOf(days("uussnnsu"))).toEqual([
      { state: "unknown", from: 0, days: 2 }, { state: "seen", from: 2, days: 2 }, { state: "not_seen", from: 4, days: 2 }, { state: "seen", from: 6, days: 1 }, { state: "unknown", from: 7, days: 1 },
    ]);
  });

  test("name the longest gap, and say it as it is: not seen, and not away", () => {
    expect(gap("s".repeat(90))).toEqual({ text: "" });
    expect(gap("u".repeat(90))).toEqual({ text: "Nobody has kept count yet" });
    expect(gap("s".repeat(40) + "n".repeat(6) + "s".repeat(40) + "nsss")).toEqual({ text: "Not seen for 6 days in November", at: 43 });
    // The line above says since when it hasn't been seen any more, and two numbers for that contradict each other.
    for (const gone of ["n".repeat(9) + "u", "n", "n".repeat(40) + "u" + "n".repeat(20)]) expect(gap("s".repeat(80) + gone)).toEqual({ text: "" });
    expect(gap("s".repeat(40) + "n".repeat(6) + "s".repeat(20) + "n".repeat(24))).toMatchObject({ text: "Not seen for 6 days in November" });
    expect(gap("n".repeat(90))).toEqual({ text: "" });
    // A laptop that goes home on Fridays.
    expect(gap("sssssnn".repeat(12) + "ssssss")).toEqual({ text: "Seen on 66 days" });
    // A day without an eye isn't one without the device.
    expect(gap("s".repeat(40) + "u".repeat(9) + "s".repeat(41))).toEqual({ text: "" });
  });

  test("on which nobody was looking for it are no days without it", async () => {
    const all = { from: "2026-09-24", days: days("sssnnnn") };
    expect(withoutLookers(all, new Date("2026-09-26T15:00:00Z")).join()).toBe(days("sssuuuu").join());
    const camera = (await createSampleApi().search({ query: "hostname:cam-aisle-7 status:stale", page: 1, pageSize: 1, facets: [] })).hits[0]!;
    renderSearch(`/device/${camera.id}`);
    expect(await screen.findByRole("img", { name: /nobody can say/ })).toBeTruthy();
    expect(document.querySelector(".days__not_seen")).toBeNull();
  });

  test("are told to everybody", async () => {
    renderSearch("/device/dev_02", { days: async () => ({ from: "2026-09-24", days: days("s".repeat(80) + "nnnuu" + "sssss") }) });
    expect(await screen.findByRole("img", { name: "Seen on 85 of the last 90 days. For 2 of them, nobody can say" })).toBeTruthy();
  });
});

test("what's wrong comes with what to do about it, the worst first", () => {
  const match = (port: number, more = {}) => ({ ip: "192.0.2.52", port, transport: "tcp", product: "p", version: "1", likely: true, caveats: [], platformUnknown: false, nvdVersions: [], vendorVersions: [], evidence: "", ...more });
  const found = (id: string, matches: ReturnType<typeof match>[], more = {}) => ({ id, severity: "critical" as const, score: 9.8, description: "", matches, exploited: { since: "2026-12-01", action: "Install the update.", ransomware: false }, ...more });
  const vulnerabilities: DeviceVulnerabilities = {
    found: [
      found("CVE-1", [match(443), match(80), match(443), match(22, { suppressedBy: "s" }), match(21, { likely: false })]),
      found("CVE-2", [match(25)], { severity: "unknown", score: undefined }),
      found("CVE-3", [match(110)], { exploited: undefined }),
      found("CVE-4", [match(111, { suppressedBy: "s" })]),
    ],
    suppressions: [],
  };
  expect([...exploitedPorts(vulnerabilities)].sort((a, b) => a - b)).toEqual([25, 80, 443]);
  expect(wrongWith(bench, vulnerabilities).map((w) => `${w.what}. ${w.then} > ${w.tab}`)).toEqual([
    "Likely affected: CVE-1 on ports 443 and 80. Exploited elsewhere. Critical, 9.8. Install the update. > vulnerabilities",
    "Likely affected: CVE-2 on port 25. Exploited elsewhere. Install the update. > vulnerabilities",
    "Redis on port 6379 answers without a password. Set one, or only let in who needs it. > services",
    "Another device uses 192.0.2.52 too. Give one of them another address. > timeline",
  ]);
  expect(wrongWith({ ...bench, services: [], bindings: [] })).toEqual([]);
  // Somebody has minutes for that, so it's first. An old reading says nothing about now.
  const power = { kind: "ups", object: "upsOutputSource", sequence: 2n, onBattery: true, label: "Power", value: "On battery", at: new Date(), stale: false, other: false };
  const left = { ...power, object: "upsEstimatedMinutesRemaining", onBattery: false, label: "Time left", value: "About 34 min" };
  expect(wrongWith({ ...bench, readings: [power, left] }, vulnerabilities)[0]).toMatchObject({ what: "It runs on battery", then: "About 34 min left.", to: "/device/dev_0e" });
  expect(wrongWith({ ...bench, services: [], bindings: [], readings: [power, { ...left, sequence: 1n }] })[0]!.then).toBe("");
  expect(wrongWith({ ...bench, services: [], bindings: [], readings: [{ ...power, stale: true }, left] })).toEqual([]);

  // Who shares its addresses is known, and if it's several of them, what that can be.
  const [space, pi, tv] = [bench.bindings[0]!.space, { id: "p", name: "spare-pi" }, { id: "t", name: "" }];
  const share = (ip: string, other: typeof pi, hasIt = true) => ({ ip, space, other, hasIt });
  const words = (shared: ReturnType<typeof share>[]) => wrongWith({ ...bench, services: [], shared }).map((w) => `${w.what}. ${w.then}`);
  expect(words([share("192.0.2.52", tv)])).toEqual(["A device without a name uses 192.0.2.52 too. Give one of them another address."]);
  expect(words([share("192.0.2.52", pi), share("192.0.2.53", pi, false), share("192.0.2.60", tv, false)])).toEqual([
    "Shares 192.0.2.52 and 192.0.2.53 with spare-pi. That's mostly one machine with two network cards.",
    "Uses 192.0.2.60 too, which a device without a name has. Give one of them another address.",
  ]);

  // Not every port is among the matches if there are many.
  const many = { found: [found("CVE-1", [match(1), match(2)], { more: { matches: 1200, likely: 254 } })], suppressions: [], exploitedPorts: [1, 2, 3] };
  expect([...exploitedPorts(many)]).toEqual([1, 2, 3]);
  expect(wrongWith({ ...bench, services: [], bindings: [] }, many)[0]!.what).toBe("Likely affected: CVE-1 on ports 1, 2, and 254 more");
});

test("a visitor says that it's one, and one that was says until when", async () => {
  const about = async (more: Partial<Device>) => {
    show(more);
    const text = (await screen.findByText("Visitor")).nextElementSibling!.textContent;
    cleanup();
    return text;
  };
  const day = new Date(2020, 2, 4, 12);
  expect(await about({ visitorSince: day })).toBe("Since March 4, 2020. Searches and alerts leave it out.");
  expect(await about({ joined: day })).toBe("Until March 4, 2020");
  show({});
  await screen.findByText("MAC");
  expect(screen.queryByText("Visitor")).toBeNull();
});

test("a device without an address says why nobody knows one", async () => {
  const address = async () => (await screen.findByText(/^Address(es)?$/, { selector: "dt" })).nextElementSibling!;
  show({ bindings: [], locations: [] });
  expect((await address()).textContent).toBe("None yet");
  cleanup();
  show({ bindings: [] });
  expect((await address()).textContent).toBe("None that anybody has seen");
  cleanup();
  const other = { id: "dev_33", name: "spare-pi" };
  const space = tank.bindings[0]!.space;
  show({ bindings: tank.bindings.map((b) => ({ ...b, to: new Date() })), shared: [{ ip: "192.0.2.60", space, other, hasIt: false }, { ip: "192.0.2.61", space, other, hasIt: false }] });
  const shared = await address();
  expect(shared.textContent).toBe("192.0.2.60, which spare-pi has192.0.2.61, which spare-pi has");
  expect(within(shared as HTMLElement).getAllByRole("link", { name: "spare-pi" })[0]!.getAttribute("href")).toBe("/device/dev_33");
});

test("a device that's fine has nothing red on its page", async () => {
  renderSearch("/device/dev_04", { vulnerabilities: async () => ({ found: [], suppressions: [] }) });
  await screen.findByRole("heading", { name: "What answers" });
  expect(screen.queryByRole("list", { name: "What's wrong with it" })).toBeNull();
});

test("the first page shows the socket it's in, with a way to the switch", async () => {
  renderSearch("/device/dev_02");
  const plugged = await screen.findByRole("region", { name: "Plugged in at" });
  await within(plugged).findByText(/1 Gbit\/s/);
  expect(plugged.textContent).toMatch(/sw-office Gi1\/0\/2storage rackVLAN 10 clients, 1 Gbit\/s, full duplex, since /);
  // What's as everywhere leads nowhere, and what's written on the port finds it.
  expect(within(plugged).queryByRole("link", { name: /bit\/s|duplex/ })).toBeNull();
  expect(within(plugged).getByRole("link", { name: "storage rack" }).getAttribute("href")).toBe("/?q=port.description%3A%22storage+rack%22");
  expect(within(plugged).getByRole("link", { name: "sw-office" }).getAttribute("href")).toBe("/device/dev_sw_office/network");
  expect(plugged.querySelector("svg.face")).not.toBeNull();
});

test("a port that runs like hardly any other leads to those that do", async () => {
  const at = { ...tank.locations[0]!, bitsPerSecond: 1e7, duplex: "half" as const, written: "" };
  show({ locations: [at] });
  const plugged = await screen.findByRole("region", { name: "Plugged in at" });
  expect(plugged.textContent).toMatch(/VLAN 10 clients, 10 Mbit\/s, half duplex, since /);
  expect(within(plugged).getByRole("link", { name: "10 Mbit/s" }).getAttribute("href")).toBe("/?q=port.speed%3A10");
  expect(within(plugged).getByRole("link", { name: "half duplex" }).getAttribute("href")).toBe("/?q=port.duplex%3Ahalf");
  cleanup();
  // A switch needn't say all of it.
  for (const [more, words] of [[{ duplex: undefined, bitsPerSecond: 1e8 }, "clients, 100 Mbit/s, since"], [{ bitsPerSecond: undefined }, "clients, half duplex, since"], [{ duplex: undefined, bitsPerSecond: undefined }, "clients, since"]] as const) {
    show({ locations: [{ ...at, ...more }] });
    expect((await screen.findByRole("region", { name: "Plugged in at" })).textContent).toContain(words);
    cleanup();
  }
});

test("a switch says for how long it's been running", async () => {
  const sample = createSampleApi();
  const running = async (started?: Date) => {
    renderSearch("/device/dev_sw_office", { switchPorts: async (id) => ({ ...(await sample.switchPorts(id)), started }) });
    const { textContent } = (await screen.findByRole("link", { name: /ports in use$/ })).closest("div")!;
    cleanup();
    return textContent;
  };
  const ago = (hours: number) => new Date(Date.now() - hours * 3_600_000);
  expect(await running(ago(812 * 24 + 1))).toMatch(/in useRunning for 812 days, since \w+ \d+, \d{4}$/);
  expect(await running(ago(25))).toMatch(/Running for 1 day, since /);
  expect(await running(ago(3))).toMatch(/Started 3 hours ago$/);
  expect(await running()).toMatch(/in use$/);
});

test("a switch shows its own ports there", async () => {
  renderSearch("/device/dev_sw_office");
  const ports = await screen.findByRole("region", { name: "Its ports" });
  expect(within(ports).getByRole("link", { name: /^\d+ of \d+ ports in use$/ }).getAttribute("href")).toBe("/device/dev_sw_office/network");
  // Its front is there, and of the list only what somebody has to look at.
  expect(within(ports).getByRole("button", { name: /^Gi1\/0\/3, up/ })).toBeTruthy();
  await within(ports).findAllByText("Likely affected");
  const rows = within(within(ports).getByRole("table", { name: "What's in each port" })).getAllByRole("row").slice(1).map((r) => r.textContent!);
  expect(rows[0]).toContain("tankLikely affected");
  expect(rows.filter((r) => !/Likely affected|New in 24 hours|errors/.test(r))).toEqual([]);
  expect(within(ports).queryByRole("link", { name: /something new or wrong/ })).toBeNull();
});

test("a switch with many wrong ports shows ten there, and leads to the others", async () => {
  const front = await createSampleApi().switchPorts("dev_sw_office");
  const switchPorts = async () => ({ ...front, ports: front.ports.map((p, i) => (p.physical && i < 30 ? { ...p, errors: { count: 5, damaged: 0 } } : p)) });
  renderSearch("/device/dev_sw_office", { switchPorts });
  const ports = await screen.findByRole("region", { name: "Its ports" });
  await within(ports).findAllByText("Likely affected");
  expect(within(within(ports).getByRole("table")).getAllByRole("row")).toHaveLength(11);
  expect(within(ports).getByRole("link", { name: /^All \d+ ports with something new or wrong$/ }).getAttribute("href")).toBe("/device/dev_sw_office/network");
});

describe("what answers", () => {
  const answers = () => screen.findByRole("region", { name: "What answers" });

  test("is in full for what was recognized, and the other ports are only numbers", async () => {
    show({ services: [tank.services.find((s) => s.port === 443)!, ...Array.from({ length: 58 }, (_, i) => silent(2000 + i))] });
    const region = await answers();
    expect(within(region).getAllByRole("article")).toHaveLength(1);
    expect(region.textContent).toContain("58 more ports are open, and say nothing");
    expect(within(region).getByRole("link", { name: "2057" }).getAttribute("href")).toBe("/?q=port%3A2057");
    expect(within(region).getByRole("link", { name: "All 59 ports" }).getAttribute("href")).toBe("/device/dev_02/services");
  });

  test("a device without a word says how many ports are open", async () => {
    show({ services: [silent(2000)] });
    expect((await answers()).textContent).toContain("1 port is open, and says nothing");
  });

  test("what a device that isn't there said is told as something past, and nobody promises to look again", async () => {
    show({ status: "stale", lastSeen: new Date(Date.now() - 9 * 86_400_000), services: [silent(2000), ...tank.services.filter((s) => s.source === "passive")] });
    const region = await screen.findByRole("region", { name: "What answered" });
    expect(region.textContent).toContain("1 port was open, and said nothing");
    expect(region.textContent).toContain("It also announced itself over");
    expect(region.querySelectorAll(".plate:not(.plate--was)")).toHaveLength(0);
    expect(document.querySelector(".device__now")!.textContent).toMatch(/^Not seen for 9 daysLast seen at Office on /);
    expect(document.body.textContent).not.toMatch(/Workers look again|Here now/);
  });

  test("a device that counts as here, but that nobody has seen for hours, isn't called here", async () => {
    show({ status: "active", lastSeen: new Date(Date.now() - 30 * 3_600_000) });
    await screen.findByRole("region", { name: "What answered" });
    expect(document.querySelector(".device__now")!.textContent).toMatch(/^Last seen at Office (yesterday at|on) /);
  });

  test("is one line if nothing does, with what the device announces", async () => {
    show({ services: tank.services.filter((s) => s.source === "passive") });
    expect((await screen.findByText("Open ports", { selector: "dt" })).nextElementSibling!.textContent).toBe("None that anyone has found");
    const announces = screen.getByText("Announces", { selector: "dt" }).nextElementSibling as HTMLElement;
    expect(announces.textContent).toBe("mDNS, UPnP, and NetBIOS");
    expect(within(announces).getByRole("link").getAttribute("href")).toBe("/device/dev_02/services");
    expect(screen.queryByRole("region", { name: "What answers" })).toBeNull();
  });
});

test("what there is to know comes before what people can change, also on a phone", async () => {
  renderSearch("/device/dev_02");
  const [about, answers, notes] = [await screen.findByRole("heading", { name: "Plugged in at" }), screen.getByRole("heading", { name: "What answers" }), await screen.findByRole("heading", { name: "Notes on it" })];
  expect(about.compareDocumentPosition(answers) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(answers.compareDocumentPosition(notes) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  // Corrections are folded: what they're about is above, and seldom wrong.
  expect(screen.getByText("Correct what it is").closest("details")!.open).toBe(false);
});

test("its facts don't say again what the top of the page says", async () => {
  renderSearch("/device/dev_02");
  expect((await screen.findByText("Also called", { selector: "dt" })).nextElementSibling!.textContent).toBe("tank.local, tank.office.example.com");
  expect(screen.queryByText("Site", { selector: "dt" })).toBeNull();
  cleanup();
  show({ hostnames: tank.hostnames.slice(0, 1) });
  await screen.findByText("MAC", { selector: "dt" });
  expect(screen.queryByText("Also called")).toBeNull();
});

test("a gateway's many addresses are folded after the first few", async () => {
  const many = (n: number) => Array.from({ length: n }, (_, i) => ({ ...tank.bindings[0]!, ip: `192.0.2.${i + 1}`, to: undefined }));
  show({ bindings: many(12) });
  const more = (await screen.findByText(/^8 more/)).closest("details")!;
  expect(more.open).toBe(false);
  expect(more.querySelectorAll("div")).toHaveLength(8);
  cleanup();
  // One isn't worth a click.
  show({ bindings: many(5) });
  await screen.findByText("Addresses", { selector: "dt" });
  expect(screen.queryByText(/more addresses/)).toBeNull();
});

test("on a phone, one link leads to the notes, if there are any or somebody may write some", async () => {
  renderSearch("/device/dev_02");
  const link = await screen.findByRole("link", { name: "Notes and tags" });
  expect(document.querySelector(link.getAttribute("href")!)!.querySelector("h2")!.textContent).toBe("Notes on it");
  cleanup();
  const bare = { ...tank, edits: { ...tank.edits, name: "", tags: [], notes: "", known: false } };
  renderSearch("/device/dev_02", { device: async () => bare }, fakeAuth({ signedIn: { username: "kit", role: "viewer" } }));
  await screen.findByRole("heading", { name: "What answers" });
  expect(screen.queryByRole("link", { name: "Notes and tags" })).toBeNull();
});

test("corrections are open while nobody knows what it is, and stay open once somebody has said", async () => {
  const user = userEvent.setup();
  const unknown = { type: "", workedOut: "", confidence: 0, reasons: [] };
  const update = async () => ({ ...tank, edits: { ...tank.edits, type: "webcam" } });
  renderSearch("/device/dev_02", { device: async () => ({ ...tank, kind: unknown }), update });
  const fold = (await screen.findByText("Correct what it is")).closest("details")!;
  expect(fold.open).toBe(true);
  await user.selectOptions(await screen.findByLabelText("Type", { selector: "select" }), "webcam");
  await waitFor(() => expect(screen.getByText("Type", { selector: "dt" }).nextElementSibling!.textContent).not.toMatch(/Not known/));
  expect(fold.open).toBe(true);
});

test("the ports come before when they're scanned, and fields have plain names", async () => {
  renderSearch("/device/dev_02/services");
  const scans = await screen.findByRole("region", { name: "Scans" });
  expect(screen.getByRole("table", { name: "Open ports" }).compareDocumentPosition(scans) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  for (const line of screen.getAllByRole("button", { name: /^\d+\/(tcp|udp)$/ })) fireEvent.click(line);
  const names = [...document.querySelectorAll(".service dt")].map((dt) => dt.textContent!);
  expect(names).toContain("Announced service");
  expect(names.filter((name) => /^[a-z]+([._][a-z0-9_]+)+$/.test(name))).toEqual([]);
});

test("readings keep their own age and other disks stay folded", async () => {
  const at = new Date();
  const recent = { kind: "printer", sequence: 1n, onBattery: false, object: "prtMarkerSuppliesTable", label: "Black toner", value: "12%", at, stale: false, other: false };
  show({ readings: [recent, { ...recent, label: "Cyan toner", sequence: 2n, value: "Some left", at: new Date(+at - 172800000), stale: true }, { ...recent, label: "/boot", value: "6% full", other: true }] });
  const section = within(await screen.findByRole("region", { name: "Toner and pages" }));
  expect(section.getByText("Some left")).toBeTruthy();
  expect(section.getByText("Last reading")).toBeTruthy();
  expect(section.getByText("/boot").closest("details")?.open).toBe(false);
  expect(section.getByText("12%")).toBeTruthy();
});

test("a device without readings has no section or control", async () => {
  show({ readings: [] });
  await screen.findByRole("heading", { name: "What answers" });
  expect(screen.queryByText("Toner and pages")).toBeNull();
  expect(screen.queryByText("Read over SNMP")).toBeNull();
});

test("on battery leads with only the runtime from that poll", async () => {
  const power = { kind: "ups", object: "upsOutputSource", sequence: 2n, onBattery: true, label: "Power", value: "On battery", at: new Date(), stale: false, other: false };
  const runtime = { ...power, object: "upsEstimatedMinutesRemaining", onBattery: false, label: "Time left", value: "About 34 min" };
  show({ readings: [runtime, power] });
  const section = within(await screen.findByRole("region", { name: "Battery backup" }));
  expect(section.getByRole("link", { name: /Alert me/ }).getAttribute("href")).toBe("/monitor/rules/add?reading=power");
  expect(section.getByText("On battery").closest(".reading-alert")?.textContent).toContain("About 34 min left");
  cleanup();
  show({ readings: [{ ...runtime, sequence: 1n }, power] });
  expect((await screen.findByText("On battery")).closest(".reading-alert")?.textContent).not.toContain("34");
  cleanup();
  show({ readings: [{ ...power, onBattery: false, value: "On mains" }] });
  expect((await screen.findByText("On mains")).closest(".reading-alert")).toBeNull();
});

test("only fresh, measured levels get warnings, before rounding", async () => {
  const disk = { kind: "storage", sequence: 1n, object: "hrStorageTable", onBattery: false, label: "Archive", value: "90% full", at: new Date(), stale: false, other: false };
  show({ readings: [{ ...disk, percent: 90 }, { ...disk, percent: 89.9 }, { ...disk, value: "Too large for this device to report" }] });
  const disks = await screen.findByRole("region", { name: "Disks" });
  expect(disks.querySelectorAll(".reading-bar")).toHaveLength(2);
  expect(within(disks).getAllByText("Nearly full")).toHaveLength(1);
  cleanup();
  const toner = { ...disk, object: "prtMarkerSuppliesTable", kind: "printer", label: "Black toner", value: "15%", percent: 14.9 };
  show({ readings: [toner, { ...toner, percent: 15 }, { ...toner, stale: true, sequence: 2n, at: new Date(0) }, { ...toner, percent: undefined, value: "Some left" }] });
  const printer = await screen.findByRole("region", { name: "Toner and pages" });
  expect(within(printer).getAllByText("Low")).toHaveLength(1);
  expect(printer.querySelectorAll(".reading-bar")).toHaveLength(3);
});

test("one poll has one age, with muted old readings and the serial in the facts", async () => {
  const at = new Date(Date.now() - 172800000);
  const serial = { kind: "printer", object: "prtGeneralTable", sequence: 4n, onBattery: false, at, stale: true, other: false, label: "Serial number", value: "AB123" };
  show({ readings: [serial, { ...serial, at: new Date(+at + 20), object: "prtMarkerSuppliesTable", label: "Black toner", value: "Some left" }] });
  const region = await screen.findByRole("region", { name: "Toner and pages" });
  expect(region.querySelectorAll(".reading")).toHaveLength(1);
  expect(region.querySelector(".reading-old")).toBeTruthy();
  expect(region.querySelector("dt")?.textContent).toContain("Black toner");
  expect(within(region).queryByText("AB123")).toBeNull();
  expect(screen.getByText("AB123").closest("bdi")).toBeTruthy();
  expect(screen.getAllByText("Serial number")).toHaveLength(1);
});

test("headings describe the reported readings and the UPS notice is prose", async () => {
  for (const [kind, object, label, title] of [
    ["printer", "prtMarkerSuppliesTable", "950XL Black", "Ink and pages"],
    ["printer", "sysUpTime", "SNMP running for", "Printer"],
    ["storage", "hrStorageTable", "Memory", "Storage"],
    ["ups", "poll", "UPS", "Battery backup"],
  ] as const) {
    const value = "This device reports no standard UPS readings.";
    show({ readings: [{ kind, object, label, value, sequence: 1n, at: new Date(), stale: false, other: false, onBattery: false, measure: title.startsWith("Ink") ? "ink" : undefined }] });
    const section = await screen.findByRole("region", { name: title });
    if (object === "poll") expect(within(section).getByText(value).closest("p")).toBeTruthy();
    cleanup();
  }
});

test("disk choices stay folded and the alert link fills the disk rule", async () => {
  const disk = { kind: "storage", object: "hrStorageTable", sequence: 1n, label: "Archive", value: "80% full", percent: 80, at: new Date(), other: false, onBattery: false, stale: false, diskToken: "disk1" };
  show({ readings: [disk] });
  const disks = within(await screen.findByRole("region", { name: "Disks" }));
  expect(disks.getByRole("button", { name: "Hide Archive", hidden: true }).closest("details")?.open).toBe(false);
  expect(disks.queryByText(/Hidden disks stay/)).toBeNull();
  expect(disks.getByRole("link", { name: /Alert me/ }).getAttribute("href")).toBe("/monitor/rules/add?reading=volume");
  cleanup();
  show({ readings: [{ ...disk, hidden: true }] });
  expect(await screen.findByText(/Hidden disks stay/)).toBeTruthy();
  expect(screen.getByText("1 disk is hidden")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Show Archive", hidden: true }).closest("details")?.open).toBe(false);
  expect(screen.queryByRole("link", { name: /Alert me/ })).toBeNull();
});
