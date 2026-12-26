import { expect, test } from "vitest";
import type { Pulled } from "./data/types";
import { details, headline } from "./pulled";

const nothing: Pulled = {
  devices: 0, atLeast: false, critical: 0, groups: [], gateways: [], behind: [], anotherWay: 0, maybeAnotherWay: 0, ways: [], missingVlans: [], anotherGateway: 0,
  vlansUnknown: 0, quiet: 0, onlyRouterKnows: 0, goesBy: [], alsoOnAnotherSwitch: 0, alsoElsewhere: 0, stillHasRouter: 0, unknown: [], eyes: [], stack: 0, down: false,
};
const gateway = { name: "gw-office", address: "192.0.2.1", node: "gw", port: "", networks: ["192.0.2.0/24"], lostBy: 0, onlyFor: [], virtual: false, onlySaysSo: false, measured: true, guessedFor: [], pulled: false };
const machine = { node: "x", name: "sw-warehouse", kind: "switch" as const, read: true, stale: false, devices: 0, picked: false, critical: false };
const way = { name: "sw-b", port: "Te1/2", to: "sw-c", workedOut: false };
const long = new Date(Date.now() - 3 * 86_400_000 - 60_000);

const cases: [what: string, of: Partial<Pulled>, says: string[]][] = [
  ["who's cut off", { devices: 38, critical: 2, gateways: [{ ...gateway, lostBy: 38 }], behind: [{ ...machine, devices: 21 }], eyes: [{ name: "eye-warehouse", unknown: false, networks: ["192.0.2.0/24"], switches: [] }] }, [
    "As far as Panoptes knows, 38 devices would be cut off from gw-office.",
    "2 of them are tagged critical.",
    "sw-warehouse is behind it with 21 of the 38.",
    "eye-warehouse would be cut off too, so nobody would hear what happens in 192.0.2.0/24.",
  ]],
  ["a switch that nobody reads", { devices: 12, atLeast: true, behind: [{ ...machine, name: "sw-lab", read: false, devices: 12 }] }, [
    "As far as Panoptes knows, at least 12 devices would be cut off from their gateway.",
    "sw-lab is behind it with all 12.",
    "sw-lab doesn't say who's on it. This is only the 12 heard behind it, so there can be more.",
  ]],
  ["one that nobody is known to be on", { atLeast: true, behind: [{ ...machine, name: "sw-lab", read: false }] }, [
    "sw-lab would be cut off, and Panoptes can't tell how many devices are behind it.",
  ]],
  ["more of them than there's room to name", { devices: 3, atLeast: true, behind: [1, 2, 3, 4, 5].map((n) => ({ ...machine, name: `sw-${n}`, read: false, devices: n === 1 ? 3 : 0 })) }, [
    "As far as Panoptes knows, at least 3 devices would be cut off from their gateway.",
    "sw-1 is behind it with all 3.",
    "sw-1 doesn't say who's on it. This is only the 3 heard behind it, so there can be more.",
    "Panoptes can't tell how many devices are behind sw-2, sw-3, and 2 more.",
  ]],
  ["one that has stopped answering", { devices: 1, atLeast: true, behind: [{ ...machine, stale: true, lastSeen: long, devices: 1, picked: true }] }, [
    "As far as Panoptes knows, at least 1 device would be cut off from its gateway.",
    "sw-warehouse has stopped answering. It was last read 3 days ago, so this is how things were then.",
  ]],
  ["what can't be said", { atLeast: true, unknown: [{ reason: "no_way", network: "192.0.2.0/24", devices: 21 }, { reason: "no_gateway", network: "198.51.100.0/24", devices: 1 }] }, [
    "Panoptes can't say whether 22 devices would still have a way to a gateway.",
    "For 21 devices in 192.0.2.0/24, no way to their gateway is known even now, so this can't be said.",
    "For 1 device in 198.51.100.0/24, no gateway is known, so this can't be said.",
  ]],
  ["what can't be said of some", { devices: 3, atLeast: true, unknown: [{ reason: "no_network", network: "", devices: 2 }] }, [
    "As far as Panoptes knows, at least 3 devices would be cut off from their gateway.",
    "For 2 more devices, it isn't known which network they're in, so this can't be said.",
  ]],
  ["another way", { anotherWay: 29, vlansUnknown: 29, ways: [way] }, [
    "As far as Panoptes knows, 29 devices depend on another way.",
    "There's another way for 29 devices, through Te1/2 of sw-b to sw-c. Whether it takes over depends on spanning tree, which isn't known here.",
    "For 29 devices, it isn't known whether their VLAN is on all of the way that's left.",
  ]],
  ["another way held in reserve by spanning tree", { anotherWay: 6, ways: [{ ...way, stpBlocked: true }] }, [
    "As far as Panoptes knows, 6 devices depend on another way.",
    "There's another way for 6 devices, through Te1/2 of sw-b to sw-c. Spanning tree holds it in reserve, so it can take over.",
  ]],
  ["a link blocked by spanning tree", { stpBlocked: true }, [
    "Spanning tree blocks this link, so nothing goes through it now.",
    "Pulling it removes a backup way.",
  ]],
  ["a link that was blocked a while ago", { stpBlocked: true, stpReadAt: new Date(Date.now() - 40 * 60_000) }, [
    "Spanning tree blocked this link when it was last read, 40 minutes ago. If it still does, nothing goes through it now.",
    "Pulling it removes a backup way.",
  ]],
  ["a blocked link that's the only known way of a switch", { stpBlocked: true, stpReadAt: new Date(Date.now() - 55 * 60_000), behind: [{ ...machine, name: "sw-attic", critical: true, wayUnknown: true }] }, [
    "Panoptes can't say whether sw-attic would be cut off.",
    "Spanning tree blocked this link when it was last read, 55 minutes ago. But not everybody's way to a gateway is known, so traffic can go through it by now.",
    "sw-attic is tagged critical.",
    "No active way to a gateway is known for sw-attic even now.",
  ]],
  ["a blocked link that's the only known way of some devices", { stpBlocked: true, unknown: [{ reason: "no_way", network: "192.0.2.0/24", devices: 6 }] }, [
    "Panoptes can't say whether 6 devices would still have a way to a gateway.",
    "Spanning tree blocks this link, as far as Panoptes knows. But not everybody's way to a gateway is known, so traffic can go through it by now.",
    "For 6 devices in 192.0.2.0/24, no way to their gateway is known even now, so this can't be said.",
  ]],
  ["a switch whose active way isn't known", { behind: [{ ...machine, name: "sw-b", critical: true, wayUnknown: true }] }, [
    "Panoptes can't say whether sw-b would be cut off.",
    "sw-b is tagged critical.",
    "No active way to a gateway is known for sw-b even now.",
  ]],
  ["maybe another way", { maybeAnotherWay: 7, ways: [{ ...way, workedOut: true }] }, [
    "As far as Panoptes knows, 7 devices depend on another way.",
    "There's maybe another way for 7 devices, through Te1/2 of sw-b to sw-c. It's only worked out from where addresses are seen.",
  ]],
  ["another way that lacks a VLAN", { devices: 6, missingVlans: [{ name: "sw-b", port: "Te1/2", vlan: 20 }, { name: "sw-b", port: "Te1/2", vlan: 30 }] }, [
    "As far as Panoptes knows, 6 devices would be cut off from their gateway.",
    "Te1/2 of sw-b would be another way, but VLAN 20 and 30 aren't on it.",
  ]],
  ["the router itself", { devices: 9, gateways: [{ ...gateway, lostBy: 9, pulled: true, virtual: true, onlyFor: ["192.0.2.0/24", "198.51.100.0/24"] }] }, [
    "As far as Panoptes knows, 9 devices would be cut off from gw-office.",
    "gw-office is the only known gateway of 192.0.2.0/24 and 198.51.100.0/24.",
    "Several routers share an address of gw-office, so another one may take over.",
  ]],
  ["another gateway", { anotherGateway: 3, gateways: [gateway, { ...gateway, name: "gw-b" }] }, [
    "As far as Panoptes knows, 3 devices lose a gateway, and another one is left.",
    "3 devices lose one gateway, and still have another as far as is known. Which one they use isn't.",
    "Checked against gw-office and gw-b.",
  ]],
  ["something that only says that it routes", { devices: 3, stillHasRouter: 3, gateways: [{ ...gateway, lostBy: 3 }, { ...gateway, name: "sw-core", onlySaysSo: true, measured: false }] }, [
    "As far as Panoptes knows, 3 devices would be cut off from gw-office.",
    "For 3 of them, sw-core is still there and says that it routes. No eye names it as a gateway, so they may not use it.",
  ]],
  ["places elsewhere", { devices: 2, alsoOnAnotherSwitch: 1, alsoElsewhere: 2 }, [
    "As far as Panoptes knows, 2 devices would be cut off from their gateway.",
    "1 device is also on the other switch, and not counted.",
    "2 devices keep another connection, and aren't counted.",
  ]],
  ["an access point that nobody is heard behind", { devices: 1, behind: [{ ...machine, name: "ap-dock", kind: "access_point", read: false, picked: true }] }, [
    "As far as Panoptes knows, 1 device would be cut off from its gateway.",
    "No clients were seen behind ap-dock. If it has any, they may go through a controller, and are missing here.",
  ]],
  ["the critical ones by name, and access points beside them", { devices: 5, critical: 1, behind: [{ ...machine, devices: 1 }, { ...machine, name: "ap-east", kind: "access_point", read: false }], groups: [{ node: "x", name: "sw-warehouse", through: "", devices: 5, more: 0, query: "", ports: ["1"], list: [{ device: { id: "d", name: "door" }, critical: true, known: false, port: "1" }] }] }, [
    "As far as Panoptes knows, 5 devices would be cut off from their gateway.",
    "1 of them is tagged critical: door.",
    "sw-warehouse is behind it with 1 of the 5.",
    "No clients were seen behind ap-east. If it has any, they may go through a controller, and are missing here.",
  ]],
  ["whoever is quiet, and whoever nobody knows the place of", { devices: 5, atLeast: true, quiet: 1, unknown: [{ reason: "no_place", network: "192.0.2.0/24", devices: 20 }, { reason: "which_vlan", network: "192.0.2.0/24", devices: 1 }, { reason: "other_switch", network: "", devices: 2 }] }, [
    "As far as Panoptes knows, at least 5 devices would be cut off from their gateway.",
    "1 of them hasn't said anything lately, and counts where it was last heard.",
    "Where 20 more devices in 192.0.2.0/24 are plugged in isn't known, so they can be cut off too.",
    "For 1 more device in 192.0.2.0/24, a way is left in one of their VLANs, and it isn't known whether that's their gateway's, so this can't be said.",
    "For 2 more devices, they're on two switches at once, and it isn't known which the other one is, so this can't be said.",
  ]],
  ["whoever only a router still has", { devices: 5, atLeast: true, onlyRouterKnows: 3 }, [
    "As far as Panoptes knows, at least 5 devices would be cut off from their gateway.",
    "3 more were on it before, and only a router still has their address.",
  ]],
  ["the same, and nobody else", { atLeast: true, onlyRouterKnows: 1 }, [
    "As far as Panoptes knows, no device loses its way to its gateway.",
    "1 device was on it before, and only a router still has its address.",
  ]],
  ["a port of a switch that doesn't say who's on it", { atLeast: true, goesBy: [{ ...machine, name: "sw-lab", read: false }], gateways: [gateway] }, [
    "sw-lab doesn't say who's on it, so Panoptes can't tell who would be cut off.",
    "Checked against gw-office.",
  ]],
  ["a port of one that doesn't say, with a switch behind it that nobody is on", { atLeast: true, behind: [machine], goesBy: [{ ...machine, name: "gw-b", kind: "router", read: false }] }, [
    "sw-warehouse would be cut off. As far as Panoptes knows, no device is on it.",
    "Panoptes can't tell how many devices are behind gw-b.",
  ]],
  ["a gateway that's only a guess, and the provider's own router", { devices: 2, atLeast: true, gateways: [{ ...gateway, name: "sw-core", lostBy: 2, onlySaysSo: true, guessedFor: ["192.0.2.0/24"] }], unknown: [{ reason: "not_ours", network: "203.0.113.0/24", devices: 1 }] }, [
    "As far as Panoptes knows, at least 2 devices would be cut off from sw-core.",
    "Nobody names a gateway of 192.0.2.0/24. sw-core says that it routes and is in several networks, so this takes it for the gateway.",
    "1 device in 203.0.113.0/24 is only known to a router, at an address on the internet that isn't yours. That's most likely your internet provider's, on the far side of the router, so this can't be said.",
  ]],
  ["several machines, one of them critical", { devices: 42, behind: [{ ...machine, devices: 6 }, { ...machine, name: "ap-lobby", kind: "access_point", read: false, devices: 13 }, { ...machine, name: "vm-host", critical: true }] }, [
    "As far as Panoptes knows, 42 devices would be cut off from their gateway.",
    "vm-host, which would be cut off too, is tagged critical.",
    "sw-warehouse is behind it with 6 of the 42, and ap-lobby with 13.",
    "vm-host is behind it too, and no device is known to be on it.",
  ]],
  ["one cable of two", { lag: { cables: 2, up: 2, left: 1 } }, ["As far as Panoptes knows, no device loses its way to its gateway.", "It's one of 2 cables that work as one. 1 of them stays up."]],
  ["the last cable of two", { devices: 3, lag: { cables: 2, up: 1, left: 0 } }, ["As far as Panoptes knows, 3 devices would be cut off from their gateway.", "Of the 2 cables that work as one, this is the only one that's up."]],
  ["something that's down", { down: true }, ["It's down or switched off, so nothing goes through it now."]],
  ["a stack, and an eye that nobody finds", { stack: 3, eyes: [{ name: "eye-lab", unknown: true, networks: [], switches: [] }] }, [
    "As far as Panoptes knows, no device loses its way to its gateway.",
    "Where eye-lab is plugged in isn't known, so it can't be said whether it would be cut off.",
    "It's a stack of 3 switches, and this is about all of them.",
  ]],
  ["a hostile name", { devices: 1, gateways: [{ ...gateway, name: "gw\u202ex", lostBy: 1 }] }, ["As far as Panoptes knows, 1 device would be cut off from gw\\u202ex."]],
];

test.each(cases)("%s", (_, of, says) => {
  const pulled = { ...nothing, ...of };
  expect([headline(pulled), ...details(pulled)]).toEqual(says);
});
