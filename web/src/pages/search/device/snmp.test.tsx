import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { describe, expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { hostile, shownAsTheyCame } from "../../../test/hostile";
import { createSampleSettings } from "../../settings/data/sample";
import { sampleReadings } from "../../settings/data/sample/single";
import type { SettingsApi, SingleEnding, SingleReading, SingleTarget } from "../../settings/data/types";
import { createSampleApi } from "../data/sample";
import type { Device } from "../data/types";
import { renderSearch } from "../testing";
import { placesOf } from "./single";

const shown = vi.hoisted(() => ({ singleDevicesShown: true }));
vi.mock("../../settings/single/shown", () => shown);

const printer = await createSampleApi().device("dev_03");
const user = userEvent.setup();

function open(device: Partial<Device> = {}, settings: Partial<SettingsApi> = {}, role: "admin" | "member" = "admin") {
  const api = { ...createSampleSettings(), ...settings };
  renderSearch(`/device/${device.id ?? "dev_03"}`, { device: async () => ({ ...printer, ...device }) }, fakeAuth({ signedIn: { username: "sam", role } }), {}, {}, api);
  return api;
}
const reading = (more: Partial<SingleReading> = {}): SingleReading => ({
  kind: "printer", address: "192.0.2.21", port: 161, space: { id: "aspace_main", name: "main" }, eye: { id: "eye_eye-office", name: "eye-office" }, login: { id: "single_printers", name: "Printers" }, refused: false, waits: "", waitsHelp: "", stopped: "", refusedWhy: "", since: new Date(), ...more,
});
const start = async () => user.click(await screen.findByRole("button", { name: "Read it over SNMP" }));
const press = (name: string | RegExp) => user.click(screen.getByRole("button", { name }));
async function newLogin(name = "panoptes") {
  await user.selectOptions(await screen.findByLabelText("Login"), "A new one");
  await user.type(screen.getByLabelText("User"), name);
  await user.type(screen.getByLabelText("Passphrase for authentication"), "first secret");
  await user.type(screen.getByLabelText("Passphrase for encryption"), "second secret");
}
async function problems() {
  const { violations } = await axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"], rules: { "color-contrast": { enabled: false }, "html-has-lang": { enabled: false } } });
  return violations.flatMap((v) => v.nodes.map((node) => `${v.id}: ${node.html}`));
}

describe("nobody sees it", () => {
  test("before it's switched on, and then nothing is asked for either", async () => {
    shown.singleDevicesShown = false;
    const single = vi.fn(async () => ({}));
    open({}, { single });
    await screen.findByRole("heading", { name: "What answers" });
    expect(screen.queryByRole("button", { name: /SNMP/ })).toBeNull();
    expect(single).not.toHaveBeenCalled();
    shown.singleDevicesShown = true;
  });

  test.each<[string, Partial<Device>, "admin" | "member"]>([
    ["who isn't an administrator", {}, "member"],
    ["on a switch", { polled: true }, "admin"],
    ["on a computer that isn't there", { kind: { ...printer.kind, type: "" }, bindings: [] }, "admin"],
    ["on a camera", { kind: { ...printer.kind, type: "webcam" } }, "admin"],
  ])("%s", async (_, device, role) => {
    open(device, {}, role);
    await screen.findByRole("heading", { name: "What answers" });
    // Long enough for an answer about it.
    await new Promise((done) => setTimeout(done, 50));
    expect(screen.queryByRole("button", { name: /SNMP/ })).toBeNull();
  });
});

test("from a printer's page to its first reading", async () => {
  const saved: SingleTarget[] = [];
  const api = createSampleSettings();
  open({}, { ...api, saveSingle: (target) => (saved.push(target), api.saveSingle(target)) });
  await start();
  // It knows what it is, and one address and eye need no question.
  expect(await screen.findByRole("radio", { name: "Printer" })).toHaveProperty("checked", true);
  await user.selectOptions(screen.getByLabelText("Login"), "Printers");
  await press("Test it");
  const result = await screen.findByRole("heading", { name: "It works. Its page will say:" });
  expect(document.activeElement).toBe(result);
  expect(screen.getByText("Cyan toner")).toBeTruthy();
  expect(screen.getByText("12%")).toBeTruthy();
  expect(screen.getByText("Low")).toBeTruthy(); // as its page says it
  expect(saved).toEqual([]);
  expect(await problems()).toEqual([]);
  await press("Save it");
  const said = await screen.findByText("Saved.");
  await waitFor(() => expect(document.activeElement).toBe(said.closest("p")));
  expect(saved).toEqual([{ deviceId: "dev_03", kind: "printer", spaceId: "aspace_main", address: "192.0.2.21", port: 161, eyeId: "eye_eye-office", loginId: "single_printers" }]);
  expect(screen.getByText("The first reading can take 15 minutes.")).toBeTruthy();
});

describe("a login that's entered there", () => {
  test("is there for the test, is corrected in place, and stays once it's saved", async () => {
    const api = open();
    await start();
    await newLogin("wrong");
    expect(screen.getByLabelText("Name of this login")).toHaveProperty("value", "Printers 2");
    await press("Test it");
    expect(await screen.findByRole("heading", { name: "It refused the login" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: /without a test/ })).toBeNull();
    // What was typed is still there, and changing it takes the answer away.
    await user.clear(screen.getByLabelText("User"));
    expect(screen.queryByRole("heading", { name: "It refused the login" })).toBeNull();
    await user.type(screen.getByLabelText("User"), "panoptes");
    await press("Test it");
    await screen.findByRole("heading", { name: /^It works/ });
    expect((await api.singleLogins()).map((l) => l.name)).toEqual(["Label printers", "Printers", "Printers 2"]);
    await press("Save it");
    await screen.findByText(/^Saved/);
    expect((await api.singleLogins()).find((l) => l.name === "Printers 2")?.devices.map((d) => d.id)).toEqual(["dev_03"]);
  });

  test("goes again if it isn't wanted", async () => {
    const api = open();
    await start();
    await newLogin();
    await press("Test it");
    await screen.findByRole("heading", { name: /^It works/ });
    await user.keyboard("{Escape}");
    await waitFor(async () => expect((await api.singleLogins()).map((l) => l.name)).toEqual(["Label printers", "Printers"]));
  });

  test("also if the form is closed while it's on its way", async () => {
    const api = createSampleSettings();
    const { promise, resolve } = Promise.withResolvers<void>();
    const testSingle = vi.fn(api.testSingle);
    open({}, { ...api, testSingle, createSingleLogin: async (...given) => (await promise, api.createSingleLogin(...given)) });
    await start();
    await newLogin();
    await press("Test it");
    await press("Cancel");
    resolve();
    await waitFor(async () => expect((await api.singleLogins()).map((l) => l.name)).toEqual(["Label printers", "Printers"]));
    expect(testSingle).not.toHaveBeenCalled();
  });

  test("with a name that's taken says so at the name", async () => {
    open();
    await start();
    await newLogin();
    await user.clear(screen.getByLabelText("Name of this login"));
    await user.type(screen.getByLabelText("Name of this login"), "Printers");
    await press("Test it");
    await waitFor(() => expect(screen.getByLabelText("Name of this login").getAttribute("aria-invalid")).toBe("true"));
  });
});

describe("what helps", () => {
  test("a printer that's asleep can be saved without a test", async () => {
    const api = open({}, { testSingle: async () => ({ problem: "timeout", message: "" }) });
    await start();
    await user.selectOptions(await screen.findByLabelText("Login"), "Label printers");
    await press("Test it");
    await screen.findByRole("heading", { name: "It didn't answer" });
    expect(screen.getByText(/may be asleep/)).toBeTruthy();
    // A wrong community string looks just the same, and nobody would think of that.
    expect(screen.getByText(/community string may be wrong/)).toBeTruthy();
    await press("Save it without a test");
    await screen.findByText(/^Saved/);
    expect((await api.single("dev_03")).reading?.login.name).toBe("Label printers");
  });

  test("a device that was reset has another identity, and is read anew if somebody says that it's still the same", async () => {
    const saveSingle = vi.fn(async () => []);
    open({}, { single: async () => ({ reading: reading() }), testSingle: async () => ({ problem: "other_device", message: "" }), saveSingle });
    await user.click(await screen.findByRole("button", { name: "Change how it's read" }));
    await user.click(await screen.findByRole("button", { name: "Test it" }));
    expect(await screen.findByRole("heading", { name: "It has another SNMP identity than before" })).toBeTruthy();
    expect(screen.getByText(/so the login wasn't sent/)).toBeTruthy();
    expect(await problems()).toEqual([]);
    expect(saveSingle).not.toHaveBeenCalled();
    await press("It's the same device, read it anew");
    await screen.findByText(/^Saved/);
    expect(saveSingle).toHaveBeenCalledWith(expect.objectContaining({ deviceId: "dev_03", address: "192.0.2.21", loginId: "single_printers" }));
  });

  test("with a community string, another device is another device", async () => {
    open({}, { single: async () => ({ reading: reading({ login: { id: "single_labels", name: "Label printers" } }) }), testSingle: async () => ({ problem: "other_device", message: "" }) });
    await user.click(await screen.findByRole("button", { name: "Change how it's read" }));
    await user.click(await screen.findByRole("button", { name: "Test it" }));
    expect(await screen.findByRole("heading", { name: "Another device has its address now" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: /read it anew/ })).toBeNull();
  });

  test("a battery backup without the standard", async () => {
    open({ kind: { ...printer.kind, type: "power-device" } }, { testSingle: async () => ({ readings: [{ ...sampleReadings("ups", new Date())[0]!, object: "poll", label: "UPS", value: "This device reports no standard UPS readings." }] }) });
    await start();
    expect(await screen.findByRole("radio", { name: "Battery backup" })).toHaveProperty("checked", true);
    await user.selectOptions(screen.getByLabelText("Login"), "Printers");
    await press("Test it");
    await screen.findByRole("heading", { name: "It answers, but not with what you want to know" });
    expect(screen.getByText(/UPS-MIB or RFC 1628/)).toBeTruthy();
    // Once is enough.
    expect(screen.queryByText("This device reports no standard UPS readings.")).toBeNull();
  });

  test.each([
    ["no address", [{ ...printer.bindings[0]!, to: new Date() }], /has no address at the moment/],
    ["an address that two use", printer.bindings.map((b) => ({ ...b, contested: true })), /Two devices use its address/],
    ["an address in no range", printer.bindings.map((b) => ({ ...b, ip: "10.9.9.9" })), /No eye has/],
  ])("%s", async (_, bindings, words) => {
    open({ bindings });
    await start();
    expect(await screen.findByText(words)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Test it" })).toBeNull();
  });

  test("a refused login comes with the eye's own reason, and a community string without a word about users", async () => {
    const message = "the device doesn't accept the user's authentication protocol or passphrase";
    for (const [login, says, not] of [["single_printers", /Compare the user/, /community string may/], ["single_labels", /community string may read everything/, /Compare the user/]] as const) {
      open({}, { single: async () => ({ reading: reading({ login: { id: login, name: "x" } }) }), testSingle: async () => ({ problem: "auth", message }) });
      await user.click(await screen.findByRole("button", { name: "Change how it's read" }));
      await user.click(await screen.findByRole("button", { name: "Test it" }));
      expect(await screen.findByText("The device doesn't accept the user's authentication protocol or passphrase")).toBeTruthy();
      expect(screen.getByText(says)).toBeTruthy();
      expect(screen.queryByText(not)).toBeNull();
      cleanup();
    }
  });

  test("a storage box that only tells of its memory says nothing useful, and the system's own disks are folded", async () => {
    const [volume, , memory, boot] = sampleReadings("storage", new Date());
    for (const [readings, title] of [[[memory!, boot!], /^It works/], [[memory!], /not with what you want to know/], [[volume!, boot!], /^It works/]] as const) {
      open({ kind: { ...printer.kind, type: "storage-misc" } }, { testSingle: async () => ({ readings: [...readings] }) });
      await start();
      await user.selectOptions(await screen.findByLabelText("Login"), "Printers");
      await press("Test it");
      await screen.findByRole("heading", { name: title });
      expect(screen.queryByText("/boot")?.closest("details")?.querySelector("summary")?.textContent).toBe(readings.includes(boot!) ? "Other disks" : undefined);
      cleanup();
    }
  });

  test("an excluded address says so, and not that a range is missing", async () => {
    const network = await createSampleSettings().network();
    open({}, { network: async () => ({ ...network, exclusions: [{ id: "x", cidr: "192.0.2.0/24", reason: "" }] }) });
    await start();
    expect((await screen.findByRole("link", { name: "Look at the exclusions" })).getAttribute("href")).toBe("/settings/exclusions");
  });

  test("the server's own reason", async () => {
    open({}, { testSingle: async () => Promise.reject(new ConnectError("the eye didn't answer; check that it is online", Code.Unavailable)) });
    await start();
    await user.selectOptions(await screen.findByLabelText("Login"), "Printers");
    await press("Test it");
    expect((await screen.findByRole("alert")).textContent).toContain("check that it is online");
  });

  test("nobody goes on before saying what it is", async () => {
    open({ kind: { ...printer.kind, type: "" } });
    await start();
    await user.selectOptions(await screen.findByLabelText("Login"), "Printers");
    await press("Test it");
    expect((await screen.findByRole("alert")).textContent).toContain("Say what it is first");
  });
});

describe("how it goes", () => {
  test("a refused login", async () => {
    open({}, { single: async () => ({ reading: reading({ refused: true }) }) });
    expect(await screen.findByText("The printer refuses the login.")).toBeTruthy();
    expect(screen.getByRole("link", { name: "SNMP logins" }).getAttribute("href")).toBe("/settings/snmp-logins");
    expect(await problems()).toEqual([]);
  });

  test("not let in yet: the eye's reason, and what happens then", async () => {
    const refusedSince = new Date(Date.now() - 600_000);
    open({}, { single: async () => ({ reading: reading({ refusedSince, refusedWhy: "the device doesn't know the user" }) }) });
    const trouble = (await screen.findByText("The printer hasn't let Panoptes in yet.")).closest("div")!;
    expect(trouble.textContent).toContain("The device doesn't know the user.If that stays so for an hour, nobody asks it any more.");
    expect(screen.queryByText(/first reading can take/)).toBeNull();
    cleanup();
    open({ readings: sampleReadings("printer", new Date()) }, { single: async () => ({ reading: reading({ refusedSince, refusedWhy: "" }) }) });
    expect(await screen.findByText(/^The printer has refused the login since/)).toBeTruthy();
  });

  test("another identity: since when, what's from before, and reading it anew", async () => {
    const saveSingle = vi.fn(async () => []);
    open({ readings: sampleReadings("printer", new Date()) }, { single: async () => ({ reading: reading({ otherSince: new Date(Date.now() - 600_000), stopped: "another device answered at this address, so the login wasn't sent" }) }), saveSingle });
    const trouble = (await screen.findByText(/^What answers there has had another SNMP identity since/)).closest("div")!;
    expect(trouble.textContent).toContain("It was reset, has a new network card, or is another device, so it doesn't get the login.");
    expect(await problems()).toEqual([]);
    await press("It's the same device, read it anew");
    await screen.findByText("It's read anew from now on.");
    expect(saveSingle).toHaveBeenCalledWith({ deviceId: "dev_03", kind: "printer", spaceId: "aspace_main", address: "192.0.2.21", port: 161, eyeId: "eye_eye-office", loginId: "single_printers" });
  });

  test("a community string says beforehand if nobody can check who gets it at the new address", async () => {
    const network = await createSampleSettings().network();
    const ranges = network.ranges.map((r) => ({ ...r, settings: { ...r.settings, reach: network.defaults.routed.reach } }));
    for (const [login, says] of [["single_labels", true], ["single_printers", false]] as const) {
      open({}, { network: async () => ({ ...network, ranges }), single: async () => ({ reading: reading({ address: "192.0.2.77", login: { id: login, name: "x" } }) }) });
      await screen.findByRole("button", { name: "Yes, read it there" });
      if (says) expect(await screen.findByText(/can't check who has the address before it asks/)).toBeTruthy();
      else expect(screen.queryByText(/can't check who has the address/)).toBeNull();
      cleanup();
    }
  });

  test("another address: is this still it?", async () => {
    const saveSingle = vi.fn(async () => ["The eye can't check who has the address."]);
    open({}, { single: async () => ({ reading: reading({ address: "192.0.2.77", port: 1161 }) }), saveSingle });
    expect(await screen.findByRole("heading", { name: "Is this still it?" })).toBeTruthy();
    await user.click(await screen.findByRole("button", { name: "Yes, read it there" }));
    // Nobody has seen a form with that here, so it's said afterwards.
    await screen.findByText("It's read at 192.0.2.21 from now on. The eye can't check who has the address.");
    expect(saveSingle).toHaveBeenCalledWith({ deviceId: "dev_03", kind: "printer", spaceId: "aspace_main", address: "192.0.2.21", port: 1161, eyeId: "eye_eye-office", loginId: "single_printers" });
  });

  test("away, kept back, silent, and fine", async () => {
    open({ bindings: [] }, { single: async () => ({ reading: reading() }) });
    expect(await screen.findByText(/It isn't at/)).toBeTruthy();
    cleanup();
    open({}, { single: async () => ({ reading: reading({ waits: "its address is excluded", waitsHelp: "Nobody asks it until somebody changes that exclusion in the settings" }) }) });
    expect((await screen.findByText("The login is kept back.")).closest("div")!.textContent).toContain("Its address is excluded. Nobody asks it until somebody changes that exclusion in the settings.");
    cleanup();
    open({}, { single: async () => ({ reading: reading({ stopped: "its disk is full" }) }) });
    expect((await screen.findByText(/has stopped reading it/)).closest("div")!.textContent).toContain("Its disk is full.");
    cleanup();
    const old = sampleReadings("printer", new Date(Date.now() - 86_400_000)).map((r) => ({ ...r, stale: true }));
    open({ readings: old }, { single: async () => ({ reading: reading() }) });
    const silent = await screen.findByText("It doesn't answer at the moment.");
    // Whoever reads the old values has to have read that first.
    expect(silent.compareDocumentPosition(screen.getByText("Black toner"))).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    cleanup();
    open({ readings: sampleReadings("printer", new Date()) }, { single: async () => ({ reading: reading() }) });
    // Nothing to do about it, so it's folded, with what people change.
    const how = (await screen.findByText("How it's read")).closest("details")!;
    expect(how.open).toBe(false);
    expect(how.textContent).toContain("Read every 15 minutes by eye-office, with the login Printers.");
    expect(within(how).queryByRole("status")).toBeNull();
  });

  test("an eye that's offline: since when, and that it's its last word", async () => {
    const eyeOffline = new Date(Date.now() - 7_200_000);
    open({}, { single: async () => ({ reading: reading({ stopped: "its disk is full", eyeOffline }) }) });
    const said = (await screen.findByText(/is offline, since/)).closest("div")!.textContent;
    expect(said).toContain("The last that it said about this device: its disk is full.");
    expect(screen.queryByText(/has stopped reading it/)).toBeNull();
    expect(screen.getByRole("link", { name: "Look at the eye" }).getAttribute("href")).toBe("/settings/eyes/eye_eye-office");
    cleanup();
    open({}, { single: async () => ({ reading: reading({ eyeOffline }) }) });
    expect((await screen.findByText(/is offline, since/)).closest("div")!.textContent).not.toContain("The last that it said");
  });

  test("it ended by itself: why, when, and at its new address again", async () => {
    let ended: SingleEnding | undefined = { kind: "printer", address: "192.0.2.77", why: "address_taken", at: new Date(Date.now() - 3_600_000) };
    const stopSingle = vi.fn(async () => void (ended = undefined));
    open({}, { single: async () => ({ ended }), stopSingle });
    const said = (await screen.findByText("Another device has its address now, so it isn't read any more.")).closest("div")!;
    expect(said.textContent).toMatch(/at 192\.0\.2\.77\. It's at 192\.0\.2\.21 now\./);
    expect(screen.queryByRole("button", { name: "Read it over SNMP" })).toBeNull();
    expect(await problems()).toEqual([]);
    await press("Read it at its new address");
    expect(await screen.findByRole("radio", { name: "Printer" })).toHaveProperty("checked", true);
    await press("Cancel");
    await press("Don't read it");
    await screen.findByText("Nobody reads it over SNMP.");
    expect(await screen.findByRole("button", { name: "Read it over SNMP" })).toBeTruthy();
    expect(stopSingle).toHaveBeenCalledWith("dev_03");
    cleanup();
    open({ bindings: [] }, { single: async () => ({ ended: { kind: "printer", address: "192.0.2.21", why: "", at: new Date() } }) });
    expect(await screen.findByText(/Nobody knows its new address yet/)).toBeTruthy();
  });

  test("it's stopped, and can be begun again", async () => {
    let now: SingleReading | undefined = reading();
    open({}, { single: async () => ({ reading: now }), stopSingle: async () => void (now = undefined) });
    await user.click(await screen.findByRole("button", { name: "Stop reading it" }));
    await user.click(screen.getAllByRole("button", { name: "Stop reading it" }).at(-1)!);
    await screen.findByText("Nobody reads it over SNMP any more.");
    expect(await screen.findByRole("button", { name: "Read it over SNMP" })).toBeTruthy();
  });

  test("another login begins with the one that it has", async () => {
    open({}, { single: async () => ({ reading: reading({ login: { id: "single_labels", name: "Label printers" }, port: 1161 }) }) });
    await user.click(await screen.findByRole("button", { name: "Change how it's read" }));
    expect(await screen.findByLabelText("Login")).toHaveProperty("value", "single_labels");
    expect(screen.getByLabelText("Port")).toHaveProperty("value", "1161");
  });
});

test("the offer and what's wrong come after the port and before the facts, with and without readings", async () => {
  const { readings: _, ...unread } = printer;
  const inOrder = async (words: string) => {
    const order = [await screen.findByRole("heading", { name: /plugged in at/i }), await screen.findByText(words), screen.getByText("MAC", { selector: "dt" }), screen.getByRole("heading", { name: "What answers" })];
    order.slice(1).forEach((one, i) => expect(order[i]!.compareDocumentPosition(one) & Node.DOCUMENT_POSITION_FOLLOWING, one.textContent!).toBeTruthy());
  };
  open({ ...unread, readings: [] });
  await inOrder("Read it over SNMP");
  for (const readings of [[], [{ kind: "printer", object: "toner", sequence: 1n, onBattery: false, label: "Black toner", value: "42%", at: new Date(), stale: false, other: false }]]) {
    cleanup();
    open({ ...unread, readings }, { single: async () => ({ reading: reading({ refused: true }) }) });
    await inOrder("The printer refuses the login.");
  }
});

test("a login goes to an address that one device has, by an eye that reaches it, best from the same network", async () => {
  const network = await createSampleSettings().network();
  const eyes = await createSampleSettings().eyes();
  const [range] = network.ranges.filter((r) => r.settings.cidr === "192.0.2.0/24" && r.space.name === "main");
  const routed = { ...range!, id: "far", eye: { id: "eye_far", name: "eye-far" }, settings: { ...range!.settings, reach: { ...network.defaults.routed.reach } } };
  const all = { ...network, ranges: [routed, range!, { ...range!, eye: { id: "eye_out", name: "out" } }, { ...range!, eye: { id: "eye_new", name: "new" } }], exclusions: [] };
  const places = placesOf(printer, all, [...eyes, { ...eyes[0]!, id: "eye_out", state: "revoked" }, { ...eyes[0]!, id: "eye_new", state: "waiting" }]);
  // Nobody has let in the keys that it has now.
  expect(placesOf(printer, all, eyes.map((e) => ({ ...e, unapproved: true }))).map((p) => p.eye.name)).not.toContain("eye-office");
  expect(places.map((p) => [p.eye.name, p.near])).toEqual([["eye-office", true], ["eye-far", false]]);
  expect(placesOf({ ...printer, bindings: printer.bindings.map((b) => ({ ...b, space: { id: "aspace_lab", name: "lab" } })) }, all, eyes)).toEqual([]);
  // Excluded there, and only there.
  const exclude = (cidr: string, space?: string) => placesOf(printer, { ...all, exclusions: [{ id: "x", cidr, space: space ? { id: space, name: space } : undefined, reason: "" }] }, eyes).length;
  expect([exclude("192.0.2.0/24"), exclude("192.0.2.0/24", "aspace_main"), exclude("192.0.2.0/24", "aspace_lab"), exclude("192.0.2.99/32")]).toEqual([0, 0, 4, 4]);
  // With IPv6, the eye can't check who has the address.
  const six = { ...printer, bindings: [{ ...printer.bindings[0]!, ip: "2001:db8::21" }] };
  expect(placesOf(six, { ...all, ranges: [{ ...range!, settings: { ...range!.settings, cidr: "2001:db8::/64" } }] }, eyes).map((p) => [p.address, p.near])).toEqual([["2001:db8::21", false]]);
});

test("nothing is shown as a device or a person wrote it", async () => {
  const settings = hostile(createSampleSettings());
  const spoiled = { ...reading({ waits: "why", stopped: "s\u202estopped\u202c" }), eye: { id: "eye_eye-office", name: "eye\u202eeye.name\u202c" }, login: { id: "single_printers", name: "login\u202elogin.name\u202c" } };
  for (const more of [{}, { waits: "" }, { waits: "", eyeOffline: new Date() }, { waits: "", refused: true }, { waits: "", address: "192.0.2.77" }]) {
    open({ readings: sampleReadings("printer", new Date()).map((r) => ({ ...r, label: "x\u202elabel\u202c", value: "y\u202evalue\u202c" })) }, { network: settings.network, eyes: settings.eyes, singleLogins: settings.singleLogins, single: async () => ({ reading: { ...spoiled, ...more } }) });
    await user.click(await screen.findByRole("button", { name: "Change how it's read" }));
    await screen.findByLabelText("Login");
    expect(shownAsTheyCame()).toEqual([]);
    cleanup();
  }
  open({}, { network: settings.network, eyes: settings.eyes, singleLogins: settings.singleLogins, testSingle: async () => ({ problem: "error", message: "m\u202emessage\u202c" }) });
  await start();
  await user.selectOptions(await screen.findByLabelText("Login"), "single_printers");
  await press("Test it");
  await screen.findByRole("heading", { name: "That didn't work" });
  expect(shownAsTheyCame()).toEqual([]);
});

test("one that ended because of network gear can be read again, once that's over", async () => {
  open({}, { single: async () => ({ ended: { kind: "storage", address: "192.0.2.21", why: "switch", at: new Date() } }) });
  expect(await screen.findByText("It, or one of its addresses, is among the network gear now, so it isn't read like this any more.")).toBeTruthy();
  await press("Read it again");
  expect(await screen.findByLabelText("Login")).toBeTruthy();
});
