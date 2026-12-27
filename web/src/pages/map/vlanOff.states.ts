// What the server could say if a VLAN were off, for tests and pictures. Every name is made up.

import type { InVlan, Pulled, PulledDevice, PulledGroup, PulledMachine, VlanOff, VlanServer } from "./data/types";

export const nothing: Pulled = {
  devices: 0, atLeast: false, critical: 0, groups: [], gateways: [], behind: [], anotherWay: 0, maybeAnotherWay: 0, ways: [], missingVlans: [], vlansUnknown: 0, quiet: 0, onlyRouterKnows: 0, goesBy: [],
  anotherGateway: 0, alsoOnAnotherSwitch: 0, alsoElsewhere: 0, stillHasRouter: 0, unknown: [], eyes: [], stack: 0, down: false, apart: [],
};
export const noOff: VlanOff = {
  vlan: 20, lose: 0, loseRestUnknown: 0, mayLose: 0, servers: [], othersUnknown: false, serversWithoutPlace: [], routers: [], managed: { switches: 0, accessPoints: 0, list: [] }, wifi: [], scopes: [],
  quietPorts: { ports: 0, list: [] }, sites: [], otherParts: [], mayGoOnTo: [], untagged: false, twoParts: false,
};
const site = (name: string) => ({ id: `site_${name.toLowerCase()}`, name });
export const inVlan = (more: Partial<InVlan> = {}): InVlan => ({ fate: "cut_off", keeps: [], tagged: false, address: "", services: [], ...more });
export const device = (name: string, port: string, type: string, its: Partial<InVlan> = {}, critical = false): PulledDevice => ({ device: { id: `dev_${name}`, name }, critical, known: true, port, type, vlans: [], inVlan: inVlan(its) });
export const server = (name: string, port: string, on: string, its: Partial<InVlan>, needs: VlanServer["needs"] = [], critical = false): VlanServer => ({ device: device(name, port, "general purpose", its, critical), on: { id: `dev_${on}`, name: on }, needs });
export const machine = (name: string, more: Partial<PulledMachine> = {}): PulledMachine => ({ node: `n_${name}`, name, kind: "switch", read: true, stale: false, devices: 0, picked: false, critical: false, device: `dev_${name}`, port: "", on: "", onDevice: "", vlans: [], ...more });
export const group = (name: string, devices: number, kinds: [string, number][], more: Partial<PulledGroup> = {}): PulledGroup => ({
  node: `n_${name}`, name, through: "", throughNode: "", portsOf: `dev_${name}`, devices, list: [], more: devices, kinds: kinds.map(([type, n]) => ({ type, devices: n })), vlans: [], device: `dev_${name}`, may: false, query: `switch:${name}`, ports: [], lose: 0, ...more,
});

const gateway = (name: string, address: string, network: string) => ({ name, address, node: "", port: "", networks: [network], lostBy: 0, onlyFor: [], virtual: false, onlySaysSo: false, measured: true, guessedFor: [], pulled: true, device: `dev_${name}` });

const annex: PulledDevice[] = [
  device("desk-annex-02", "1:3", "general purpose"), device("desk-annex-11", "1:7", "general purpose"), device("desk-annex-12", "1:8", "general purpose"), device("desk-annex-15", "1:9", "general purpose"),
  device("vm-host-annex", "1:20", "general purpose", { tagged: true, keeps: [10, 99], fate: "loses" }), device("cam-annex-1", "1:31", "webcam"), device("cam-annex-2", "1:32", "webcam", { tagged: true, keeps: [60], fate: "loses" }),
  ...[2041, 2042, 2043, 2047].map((n, i) => device(`phone-${n}`, `1:${7 + i}`, "VoIP phone", { tagged: true })),
];

/** The seven that were drawn before this was built, but for the two that only choose a VLAN. */
export const states = {
  server: {
    ...nothing, devices: 37, critical: 1, gateways: [gateway("core-north", "10.20.0.1", "10.20.0.0/22")],
    groups: [group("sw-server-01", 24, [["general purpose", 22], ["storage-misc", 2]], { lose: 8 }), group("sw-server-02", 15, [["general purpose", 14], ["", 1]], { lose: 2 }), group("sw-south-01", 4, [["general purpose", 3], ["webcam", 1]])],
    off: {
      ...noOff, lose: 12, othersUnknown: true, sites: [site("Main"), site("South")], otherParts: [{ switch: { id: "dev_sw-harbor-01", name: "sw-harbor-01" }, sites: [site("Harbor")], devices: 14 }], serversWithoutPlace: ["dhcp-02"], mayGoOnTo: ["sw-far"],
      servers: [
        server("dc-01", "1:3", "sw-server-01", { address: "10.20.0.10", services: ["directory", "dns"] }, [{ from: "dns", probably: false, number: 14, shared: "one_of_two", networks: [{ cidr: "10.30.0.0/22", number: 0 }, { cidr: "10.40.0.0/22", number: 0 }] }], true),
        server("dhcp-1", "1:7", "sw-server-01", { address: "10.20.0.12", services: ["dhcp"] }, [
          { from: "scopes", probably: false, number: 14, shared: "only_one", networks: [{ cidr: "10.30.0.0/22", number: 412 }, { cidr: "10.40.0.0/22", number: 388 }, { cidr: "10.31.0.0/23", number: 240 }, { cidr: "10.50.0.0/24", number: 97 }] },
          { from: "dns", probably: false, number: 1, shared: "only_one", networks: [{ cidr: "10.50.0.0/24", number: 0 }] },
        ]),
        server("nps-01", "2:3", "sw-server-02", { address: "10.20.0.14", services: ["sign_in"] }, [{ from: "sign_ins", probably: false, number: 640, networks: [] }]),
        server("files-01", "1:12", "sw-server-01", { address: "10.20.0.31", services: ["files"], keeps: [99], fate: "loses" }),
        server("db-01", "1:14", "sw-server-01", { address: "10.20.0.40", services: ["database"], keeps: [60], fate: "loses" }),
        server("intranet-01", "2:9", "sw-server-02", { address: "10.20.0.52", services: ["web"] }),
      ],
    },
  },
  management: {
    ...nothing, gateways: [gateway("core-north", "10.99.0.1", "10.99.0.0/22")], eyes: [{ name: "eye-north", unknown: false, networks: [], switches: Array.from({ length: 48 }, (_, i) => `sw-${i}`) }],
    off: {
      ...noOff, vlan: 99, sites: [site("Main"), site("South")],
      managed: {
        switches: 38, accessPoints: 96,
        list: [
          machine("core-south", { critical: true, address: "10.99.0.2" }), machine("sw-server-01", { critical: true, address: "10.99.0.21" }), ...Array.from({ length: 36 }, (_, i) => machine(`sw-hall-${i + 1}`, { address: `10.99.0.${40 + i}` })),
          ...Array.from({ length: 96 }, (_, i) => machine(`ap-hall-${i + 1}`, { kind: "access_point", read: false, address: `10.99.1.${1 + i}`, port: `1:${1 + (i % 48)}`, on: `sw-hall-${1 + (i % 36)}`, onDevice: `dev_sw-hall-${1 + (i % 36)}` })),
        ],
      },
    },
  },
  link: {
    ...nothing,
    off: {
      ...noOff, vlan: 4001, sites: [site("Main")],
      routers: [
        { machine: machine("core-north", { kind: "router", port: "1:1", on: "core-north", onDevice: "dev_core-north", address: "198.51.100.17" }), defaultRoute: false },
        { machine: machine("core-south", { kind: "router", port: "1:1", on: "core-south", onDevice: "dev_core-south", address: "198.51.100.18" }), defaultRoute: true },
      ],
    },
  },
  trunk: {
    ...nothing, devices: 9, ways: [{ name: "sw-annex-04", port: "1:24", to: "core-south", workedOut: false, stpBlocked: true }],
    groups: [group("sw-annex-04", 11, [["general purpose", 5], ["VoIP phone", 4], ["webcam", 2]], { list: annex, more: 0, lose: 2, ports: annex.map((d) => d.port) })], off: { ...noOff, lose: 2, othersUnknown: true },
  },
  point: {
    ...nothing,
    off: { ...noOff, vlan: 30, wifi: [{ name: "Guests", on: { switches: 0, accessPoints: 1, list: [machine("ap-annex-03", { kind: "access_point", read: false, port: "1:43", on: "sw-annex-04", onDevice: "dev_sw-annex-04", vlans: [30, 40, 99] })] } }] },
  },
} satisfies Record<string, Pulled>;
