import { screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Device, Fact, Facts, System } from "../data/types";
import { renderSearch } from "../testing";

const tank = await createSampleApi().device("dev_02");
const fact = (value: string, more: Partial<Fact> = {}): Fact => ({ value, several: [], probably: false, readAt: new Date(Date.now() - 5 * 60_000), from: "itself", reasons: [], ...more });
const runs = (value: string, more: Partial<System> = {}): System => ({ ...fact(value), key: value.toLowerCase(), version: "", builtOn: "", builtOnVersion: "", product: false, ...more });
const show = (facts: Facts, more: Partial<Device> = {}) => renderSearch("/device/dev_02", { device: async () => ({ ...tank, services: [], facts, ...more }) });
const kind = (type: string, confidence = 0.95) => ({ type, workedOut: type, confidence, reasons: [] });

/** The list as people read it: "Made by: Example". */
async function said(): Promise<string[]> {
  const list = (await screen.findByText("Type", { selector: "dt" })).closest("dl")!;
  return [...list.querySelectorAll("dt")].map((dt) => `${dt.textContent}: ${dt.nextElementSibling!.textContent}`);
}

test("a product line goes before the type, and what it's built on goes with the firmware", async () => {
  show(
    { maker: fact("Northgate"), model: fact("NG-48P"), firmware: fact("7.2.14"), system: runs("Edge", { product: true, builtOn: "Linux", builtOnVersion: "5.10" }) },
    { kind: kind("switch"), macs: [{ mac: "00:00:5e:00:53:01", vendor: "Northgate Networks", randomized: false, reports: [] }] },
  );
  expect(await said()).toEqual(["Made by: Northgate", "Model: NG-48P", "Type: Edge switch", "Firmware: 7.2.14, on Linux 5.10"]);
  expect(screen.getByRole("link", { name: "Northgate" }).getAttribute("href")).toBe("/?q=vendor%3A%22Northgate+Networks%22");
  expect(screen.getByText(/^That's what it says itself/).textContent).toBe("That's what it says itself, last 5 minutes ago.");
});

test("a serial number and an asset ID can be searched for, and are its own word", async () => {
  show({ model: fact("EX 411"), firmware: fact("5.9.7"), serial: fact("X-77"), asset: fact("IT-0042") }, { kind: kind("VoIP phone"), macs: [] });
  expect(await said()).toEqual(["Model: EX 411", "Serial: X-77", "Asset ID: IT-0042", "Type: desk phone", "Firmware: 5.9.7"]);
  expect(screen.getByRole("link", { name: "X-77" }).getAttribute("href")).toBe("/?q=device.serial%3AX-77");
  expect(screen.getByRole("link", { name: "IT-0042" }).getAttribute("href")).toBe("/?q=device.asset%3AIT-0042");
  expect(screen.getByText(/^That's what it says itself/)).toBeTruthy();
});

test("what's only probable says so, and the maker of its network card is another matter", async () => {
  show({ maker: fact("Example", { probably: true }), system: runs("Debian", { probably: true, version: "12", builtOn: "Linux" }) }, { kind: kind("general purpose", 0.7), macs: [{ mac: "00:00:5e:00:53:01", vendor: "Espressif", randomized: false, reports: [] }] });
  expect(await said()).toEqual(["Made by: Probably Example", "Type: Probably computer", "System: Probably Debian 12, on Linux"]);
  expect(screen.getByText("MAC", { selector: "dt" }).nextElementSibling!.textContent).toBe("00:00:5e:00:53:01Registered to Espressif");
});

test("a product line that's only probable isn't put in front of the type as if it were certain", async () => {
  show({ system: runs("Edge", { product: true, probably: true }) }, { kind: kind("switch"), macs: [] });
  expect(await said()).toEqual(["Type: switch, probably Edge"]);
});

test("a stack of many models names a few of them and says how many more", async () => {
  show({ model: fact("", { several: ["A-1", "B-2", "C-3", "D-4", "E-5"] }) }, { kind: kind("switch"), macs: [] });
  expect(await said()).toEqual(["Models: A-1, B-2, C-3 and 2 more in one stack", "Type: switch"]);
});

test("a board that's called like its company says so once", async () => {
  show({ maker: fact("Raspberry Pi"), model: fact("Raspberry Pi") }, { kind: kind("general purpose"), macs: [{ mac: "00:00:5e:00:53:01", vendor: "Raspberry Pi Foundation", randomized: false, reports: [] }] });
  expect(await said()).toEqual(["Model: Raspberry Pi", "Type: computer"]);
});

test("what's known by its MAC address isn't called its own word", async () => {
  show({ maker: fact("Example", { from: "address", readAt: undefined }), system: runs("Debian", { probably: true }) }, { kind: kind("general purpose"), macs: [] });
  await said();
  expect([...document.querySelectorAll(".facts__said > div")].map((d) => d.textContent)).toEqual(["The system is what it says itself, last 5 minutes ago.", "The maker is known by its MAC address."]);
});

test("what only its ports show isn't called its own word", async () => {
  show({ maker: fact("Example"), system: runs("Debian", { probably: true, from: "ports", readAt: new Date(Date.now() - 3 * 3_600_000) }) }, { kind: kind("general purpose"), macs: [] });
  await said();
  expect([...document.querySelectorAll(".facts__said > div")].map((d) => d.textContent)).toEqual(["The maker is what it says itself, last 5 minutes ago.", "Its open ports show the system, last 3 hours ago."]);
});

const on = (value: string, key: string, more: Partial<Fact> = {}) => ({ ...fact(value, more), key, onProbably: false });

test("a virtual machine is called one in place of a computer, and leads to the others", async () => {
  show({ virtual: on("VMware", "vmware", { probably: true, from: "address", readAt: undefined }), system: runs("Debian") }, { kind: kind("general purpose"), macs: [] });
  expect(await said()).toEqual(["Type: Probably a virtual machine, on VMware", "System: Debian"]);
  expect(screen.getByRole("link", { name: "virtual machine" }).getAttribute("href")).toBe("/?q=virtual%3Ayes");
  expect(screen.getByRole("link", { name: "VMware" }).getAttribute("href")).toBe("/?q=virtual%3Avmware");
  expect([...document.querySelectorAll(".facts__said > div")].map((d) => d.textContent)).toEqual(["That's what it says itself, last 5 minutes ago."]);
});

test("what makes it a virtual machine is with the type, and not with the rest", async () => {
  const reasons = [{ rule: "r", type: "VMware", because: ['address of a guest "vmware"'], overruled: false, why: "They all do." }];
  show({ virtual: on("VMware", "vmware", { probably: true, from: "address", readAt: undefined, reasons }), system: runs("Debian") }, { kind: kind("general purpose"), macs: [] });
  const why = (await screen.findAllByText("Why")).map((w) => w.closest("details")!);
  expect(why).toHaveLength(1);
  expect(why[0]!.closest("dd")!.previousElementSibling!.textContent).toBe("Type");
  expect(within(why[0]!).getByRole("listitem").textContent).toBe('VMware: They all do. Seen: address of a guest "vmware"');
});

test("one that has moved is certainly a virtual machine, and only probably on that", async () => {
  show({ virtual: { ...on("VMware", "vmware"), onProbably: true } }, { kind: kind("general purpose"), macs: [] });
  expect(await said()).toEqual(["Type: Virtual machine, probably on VMware"]);
});

test("a virtual firewall is a firewall first", async () => {
  show({ virtual: on("", "other", { probably: true }) }, { kind: kind("firewall"), macs: [] });
  expect(await said()).toEqual(["Type: firewallProbably a virtual machine"]);
});

test("one that nobody knows anything else about is a virtual machine", async () => {
  show({ virtual: on("Proxmox", "proxmox") }, { kind: kind(""), macs: [] });
  expect(await said()).toEqual(["Type: Virtual machine on Proxmox"]);
});

test("what somebody says is no virtual machine is a computer", async () => {
  show({ virtual: on("", "no", { from: "person", readAt: undefined }) }, { kind: kind("general purpose"), macs: [] });
  expect(await said()).toEqual(["Type: computerSomebody here has said that it's no virtual machine."]);
});

test("one that says two things about its system has both", async () => {
  show({ system: runs("", { several: ["macOS", "Windows"] }) }, { kind: kind("general purpose"), macs: [] });
  expect(await said()).toEqual(["Type: computer", "System: macOS and Windows. It shows signs of both: it has two, or it was changed in the last week"]);
});

test("a stack of different models has all of them", async () => {
  show({ model: fact("", { several: ["NG-24P", "NG-48P"] }) }, { kind: kind("switch"), macs: [] });
  expect(await said()).toEqual(["Models: NG-24P, NG-48P in one stack", "Type: switch"]);
});

test("what a rule says for several facts is there once", async () => {
  const reasons = (type: string) => [{ rule: "r", type, because: ['snmp.description "x"'], overruled: false, why: "They all do." }];
  show({ maker: fact("Example", { reasons: reasons("Example") }), model: fact("EX-1", { reasons: reasons("EX-1") }) }, { kind: kind("switch") });
  const why = (await screen.findByText("Why")).closest("details")!;
  expect(within(why).getAllByRole("listitem").map((li) => li.textContent)).toEqual(['Example, EX-1: They all do. Seen: snmp.description "x"']);
});

test("systems that only its ports name aren't taken for its own", async () => {
  show({}, { kind: kind("broadband router"), macs: [], services: [{ ...tank.services[0]!, fields: [{ filter: "service.os", value: "Debian" }] }] });
  expect(await said()).toEqual(["Type: internet router", "On its ports: Debian"]);
  expect(screen.queryByText(/^That's what it says itself/)).toBeNull();
});

test.each([
  [false, false, "Regular support ends in October 2025. Paid updates for businesses run until October 2028"],
  [true, false, "Regular support ended in October 2025. Paid updates for businesses run until October 2028"],
  [true, true, "Regular support ended in October 2025, and paid updates for businesses in October 2028"],
] as const)("both dates, regular ended %s, paid ended %s", async (regularEnded, ended, words) => {
  show({ system: runs("Windows", { version: "10 22H2", support: { end: "2025-10-14", regularEnded, ended, probable: false, paidUntil: "2028-10-10" } }) });
  expect(await screen.findByText(words + ", according to endoflife.date.")).toBeTruthy();
});

test("all editions have ended", async () => {
  show({ system: runs("Windows", { version: "11 23H2", support: { end: "2026-11-10", ended: true, allEditions: true, probable: false } }) });
  expect((await screen.findByText("Support has ended for every edition, the last one in November 2026, according to endoflife.date.")).closest("dd")?.textContent).toContain("Windows 11 23H2");
});

test("the condition goes with the guessed firmware", async () => {
  show({ firmware: fact("17.9.4a", { probably: true }), system: runs("Cisco IOS XE", { support: { end: "2026-09-30", ended: false, probable: true } }) });
  expect((await screen.findByText("If this is the release, support ends in September 2026, according to endoflife.date.")).closest("dd")?.textContent).toContain("17.9.4a");
});
