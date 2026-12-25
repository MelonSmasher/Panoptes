import { expect, test } from "vitest";
import { contestWords, isRouters, type Contest } from "./contest";

const [core, printer, laptop] = [{ id: "core", name: "core-1" }, { id: "p", name: "printer" }, { id: "l", name: "" }];
const vrrp = { protocol: "vrrp", group: 10, mac: "00:00:5e:00:01:0a" };
const hsrp = { protocol: "hsrp", group: 5, mac: "00:00:0c:07:ac:05" };
const contest = (more: Partial<Contest>): Contest => ({ others: [], gateways: [], ...more });
const danger = ". If that's no mistake, somebody may be reading everybody's traffic";

test("two devices, or more, with the same address", () => {
  expect(contestWords(printer, contest({ others: [laptop] }))).toBe("Is used by two devices: printer and a device without a name");
  expect(contestWords(printer, contest({ others: [core, laptop] }))).toBe("Is used by 3 devices: printer, core-1 and a device without a name");
  expect(isRouters(contest({ others: [laptop] }))).toBe(false);
  const cards = "That's mostly one machine with two network cards, but somebody who answers for both looks the same";
  expect(contestWords(printer, contest({ others: [laptop], also: ["192.0.2.8"] }))).toBe(`Is used by two devices: printer and a device without a name. They share 192.0.2.8 too. ${cards}`);
  expect(contestWords(printer, contest({ others: [laptop], also: ["192.0.2.8", "192.0.2.9", "192.0.2.10", "192.0.2.11"] }))).toContain("They share 192.0.2.8, 192.0.2.9, and 2 more too.");
});

test("a router's address is the worst one to lose, and it says why", () => {
  // Whichever of them the event is about, the router isn't one of those who took it.
  for (const words of [contestWords(core, contest({ others: [printer], polled: core })), contestWords(printer, contest({ others: [core], polled: core })), contestWords(printer, contest({ polled: core }))]) {
    expect(words).toBe(`Is the address of core-1, a switch or router, and printer uses it too${danger}`);
  }
  expect(contestWords(printer, contest({ others: [laptop], gateways: [vrrp] }))).toBe(`Is the address of a virtual gateway, VRRP group 10, and printer and a device without a name use it too${danger}`);
  expect(contestWords(undefined, contest({ gateways: [vrrp, hsrp] }))).toBe(`Is the address of two virtual gateways, VRRP group 10 and HSRP group 5${danger}`);
  expect(contestWords(printer, contest({ gateways: [vrrp], polled: core }))).toBe(`Is the address of core-1, a switch or router, and of a virtual gateway, VRRP group 10, and printer uses it too${danger}`);
});
