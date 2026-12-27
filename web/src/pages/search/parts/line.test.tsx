import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import type { Hit, HitFacts } from "../data/types";
import { lineOf, shortLineOf } from "./line";
import { Symbol } from "./Symbol";

const fact = (value: string, probably = false) => ({ value, several: [], probably });
const runs = (value: string, key: string, more: Partial<HitFacts["system"]> = {}) => ({ ...fact(value), key, version: "", product: false, ...more });
const on = (value: string, key: string, probably = false) => ({ ...fact(value, probably), key, onProbably: false });
const of = (type: string | undefined, facts: HitFacts): Pick<Hit, "type" | "facts"> => ({ type, facts });

test.each<[string, string, Pick<Hit, "type" | "facts">]>([
  ["", "", of(undefined, {})],
  ["Camera", "Camera", of("webcam", {})],
  ["Northgate NG-48, Edge switch", "NG-48", of("switch", { maker: fact("Northgate"), model: fact("NG-48"), system: runs("Edge", "edge", { product: true }) })],
  ["Edge switch", "Edge switch", of("switch", { system: runs("Edge", "edge", { product: true }) })],
  ["Northgate switch, probably NG-48", "Northgate switch", of("switch", { maker: fact("Northgate"), model: fact("NG-48", true) })],
  // Each is certain or not on its own.
  ["Probably Northgate NG-48, switch", "Probably NG-48", of("switch", { maker: fact("Northgate", true), model: fact("NG-48", true) })],
  ["NG-48, switch", "NG-48", of("switch", { maker: fact("Northgate", true), model: fact("NG-48") })],
  ["Northgate computer, probably N-1, Debian", "Northgate computer", of("general purpose", { maker: fact("Northgate"), model: fact("N-1", true), system: runs("Debian", "debian") })],
  ["Switch, probably Edge", "Switch, probably Edge", of("switch", { system: runs("Edge", "edge", { product: true, probably: true }) })],
  ["Northgate NG-48, switch, probably Edge", "NG-48", of("switch", { maker: fact("Northgate"), model: fact("NG-48"), system: runs("Edge", "edge", { product: true, probably: true }) })],
  ["A-1, B-2, C-3 and 2 more, switch", "A-1, B-2, C-3 and 2 more", of("switch", { model: { value: "", several: ["A-1", "B-2", "C-3", "D-4", "E-5"], probably: false } })],
  ["Probably NG-48, switch", "Probably NG-48", of("switch", { model: fact("NG-48", true) })],
  ["A-1, B-2, switch", "A-1, B-2", of("switch", { model: { value: "", several: ["A-1", "B-2"], probably: false } })],
  ["Windows 11 23H2", "Windows 11 23H2", of("general purpose", { system: runs("Windows", "windows", { version: "11 23H2" }) })],
  ["Probably Mac", "Probably Mac", of("general purpose", { maker: fact("Apple", true), system: runs("macOS", "macos", { probably: true }) })],
  ["Probably iPhone or iPad", "Probably iPhone or iPad", of(undefined, { system: runs("iOS or iPadOS", "ios-or-ipados", { probably: true }) })],
  // Both give the same signs, so the type decides.
  ["Probably iPhone", "Probably iPhone", of("phone", { system: runs("iOS or iPadOS", "ios-or-ipados", { probably: true }) })],
  ["Probably Apple TV", "Probably Apple TV", of("media device", { maker: fact("Apple", true), system: runs("tvOS", "tvos", { probably: true }) })],
  ["Apple AppleTV14,1, TV or speaker", "Apple TV", of("media device", { maker: fact("Apple"), model: fact("AppleTV14,1"), system: runs("tvOS", "tvos") })],
  ["Probably iPad", "Probably iPad", of("PDA", { system: runs("iOS or iPadOS", "ios-or-ipados", { probably: true }) })],
  // Anything but a computer, a phone or a tablet is what it is first.
  ["TV or speaker, Android 12", "TV or speaker, Android 12", of("media device", { system: runs("Android", "android", { version: "12" }) })],
  ["Philips device", "Philips device", of("specialized", { maker: fact("Philips") })],
  ["Philips Hue Bridge", "Hue Bridge", of("specialized", { maker: fact("Philips"), model: fact("Hue Bridge") })],
  ["Example device", "Example device", of(undefined, { maker: fact("Example") })],
  ["Example camera", "Example camera", of("webcam", { maker: fact("Example") })],
  ["Example, TV or speaker", "Example, TV or speaker", of("media device", { maker: fact("Example") })],
  ["Camera, probably Example", "Camera, probably Example", of("webcam", { maker: fact("Example", true) })],
  // Next to a computer's model, what it runs says more than that it's a computer. The company is called like the board.
  ["Raspberry Pi, probably Debian", "Raspberry Pi, probably Debian", of("general purpose", { maker: fact("Raspberry Pi"), model: fact("Raspberry Pi"), system: runs("Debian", "debian", { probably: true }) })],
  ["Probably Raspberry Pi", "Probably Raspberry Pi", of(undefined, { maker: fact("Raspberry Pi", true), model: fact("Raspberry Pi", true) })],
  ["Sony PlayStation, game console", "PlayStation", of("game console", { maker: fact("Sony"), model: fact("PlayStation") })],
  // A virtual machine is one in place of a computer. Anything else is one besides.
  ["Probably a virtual machine, on VMware", "Probably a virtual machine, on VMware", of("general purpose", { virtual: on("VMware", "vmware", true) })],
  ["Virtual machine on VMware", "Virtual machine on VMware", of(undefined, { virtual: on("VMware", "vmware") })],
  ["Virtual machine, probably on VMware", "Virtual machine, probably on VMware", of(undefined, { virtual: { ...on("VMware", "vmware"), onProbably: true } })],
  ["Probably a virtual machine", "Probably a virtual machine", of("general purpose", { virtual: on("", "other", true) })],
  // In a row, the symbol says it. That it's only probable takes a word.
  ["Debian 12, virtual machine on Proxmox", "Debian 12", of("general purpose", { system: runs("Debian", "debian", { version: "12" }), virtual: on("Proxmox", "proxmox") })],
  ["Debian 12, probably a virtual machine, on Proxmox", "Probably virtual, Debian 12", of("general purpose", { system: runs("Debian", "debian", { version: "12" }), virtual: on("Proxmox", "proxmox", true) })],
  ["Probably Debian, probably a virtual machine, on Proxmox", "Probably virtual, probably Debian", of("general purpose", { system: runs("Debian", "debian", { probably: true }), virtual: on("Proxmox", "proxmox", true) })],
  ["Example EX-1, Debian, probably a virtual machine, on KVM", "Probably virtual, EX-1, Debian", of("general purpose", { maker: fact("Example"), model: fact("EX-1"), system: runs("Debian", "debian"), virtual: on("KVM", "kvm", true) })],
  ["Example EX-1, Debian, virtual machine on KVM", "EX-1, Debian", of("general purpose", { maker: fact("Example"), model: fact("EX-1"), system: runs("Debian", "debian"), virtual: on("KVM", "kvm") })],
  ["Firewall, virtual machine", "Firewall, virtual machine", of("firewall", { virtual: on("", "other") })],
  ["Firewall, probably a virtual machine, on KVM", "Firewall, probably a virtual machine", of("firewall", { virtual: on("KVM", "kvm", true) })],
  ["Example router, virtual machine on KVM", "Example router, virtual machine", of("router", { maker: fact("Example"), virtual: on("KVM", "kvm") })],
  ["Computer", "Computer", of("general purpose", { virtual: on("", "no") })],
  // It says two things. Which one is true is for its page.
  ["Computer", "Computer", of("general purpose", { system: { ...runs("", ""), several: ["macOS", "Windows"] } })],
])("%s", (line, short, hit) => {
  expect(lineOf(hit)).toBe(line);
  expect(shortLineOf(hit)).toBe(short);
});

test("a symbol is solid if the device is here and hollow if it isn't, and has words", () => {
  render(
    <>
      <Symbol type="switch" facts={{}} here label="Switch" />
      <Symbol type="webcam" facts={{}} here={false} label={"Camera\u202e"} />
      <Symbol type="something new" facts={{}} here label="Something new" />
      <Symbol facts={{}} here label="" />
    </>,
  );
  const [first, second, third, ...more] = screen.getAllByRole("img");
  expect(first!.getAttribute("class")).toBe("symbol");
  expect(second!.getAttribute("class")).toBe("symbol symbol--was");
  expect(second!.getAttribute("aria-label")).toBe("Camera\\u202e");
  expect(third!.querySelector("path")!.getAttribute("d")).not.toBe("");
  expect(more).toEqual([]); // nobody knows what the last one is
});

test("a system that says more than the type decides, unless it's only probable", () => {
  const shape = (probably: boolean) => render(<Symbol type="phone" facts={{ system: runs("watchOS", "watchos", { probably }) }} here label="x" />).container.querySelector("path")!.getAttribute("d");
  expect(shape(false)).not.toBe(shape(true));
});

test("a virtual machine has a symbol of its own, and a virtual firewall is still a firewall", () => {
  const shape = (type: string | undefined, key?: string) => render(<Symbol type={type} facts={{ virtual: key ? on("", key) : undefined }} here label="x" />).container.querySelector("path")!.getAttribute("d");
  expect(shape("general purpose", "other")).not.toBe(shape("general purpose"));
  expect(shape(undefined, "vmware")).toBe(shape("general purpose", "other"));
  expect(shape("firewall", "vmware")).toBe(shape("firewall"));
  expect(shape("general purpose", "no")).toBe(shape("general purpose"));
});

test("a Raspberry Pi is a board and no laptop, unless it's something else first", () => {
  const shape = (type: string | undefined, model?: string) => render(<Symbol type={type} facts={{ model: model ? fact(model) : undefined }} here label="x" />).container.querySelector("path")!.getAttribute("d");
  expect(shape("general purpose", "Raspberry Pi")).not.toBe(shape("general purpose"));
  expect(shape(undefined, "Raspberry Pi")).toBe(shape("general purpose", "Raspberry Pi"));
  expect(shape("media device", "Raspberry Pi")).toBe(shape("media device"));
});
