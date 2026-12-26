// The made-up networks that the sample devices are on, using only the address ranges set aside
// for examples.

import { branches } from "../../../search/data/sample/devices";
import type { Attached, Collector, CommonPorts, Eye, EyeStatus, MacBlock, Named, Network, PortScan, Range, RangeOffer, RangeSettings, Routed, Site, VisitorNetwork, WifiPlace } from "../types";

const second = 1000;
const minute = 60 * second;
const hour = 60 * minute;
const day = 24 * hour;

export const attached: Attached = {
  kind: "attached",
  interface: "",
  sweepMinutes: 30,
  refreshMinutes: 5,
  ipv6ProbeMinutes: 30,
  neighborTableMinutes: 5,
  listen: ["arp", "dhcp", "dhcpv6", "mdns", "ssdp", "netbios", "ndp", "lldp", "cdp"],
  askMinutes: 15,
};

export const routed: Routed = { kind: "routed", anchor: "", sweepMinutes: 30, tcpPorts: [22, 80, 443, 445, 3389, 8080] };

const settings = (reach: Attached | Routed): RangeSettings => ({
  eyeId: "",
  cidr: "",
  siteId: "",
  spaceId: "",
  reach,
  reverseDns: true,
  resolvers: [],
  packetsPerSecond: 0,
  portScan: true,
});

export const defaults = { attached: settings(attached), routed: settings(routed) };

export const builtInPorts: CommonPorts = {
  tcp: [22, 53, 80, 139, 443, 445, 515, 554, 631, 3389, 5900, 8080, 8443, 9100],
  udp: [53, 67, 68, 123, 137, 138, 161, 1900, 5353],
  builtIn: true,
};

/** The blocks of MAC addresses that Panoptes comes with. */
export const builtInBlocks: MacBlock[] = [
  { prefix: "02:42", note: "Docker's containers", builtIn: true },
  { prefix: "02:bf", note: "Microsoft's Network Load Balancing", builtIn: true },
  { prefix: "03:bf", note: "Microsoft's Network Load Balancing, with multicast", builtIn: true },
  { prefix: "52:54:00", note: "Virtual machines of QEMU and KVM", builtIn: true },
];

/** Whether the sample's workers scan a range. See sampleWorkers. The guest network has none. */
export function sampleScans(space: Named, { cidr, portScan }: RangeSettings): PortScan {
  if (!portScan) return { state: "off" };
  if (space.name === "guest") return { state: "no_worker" };
  if (space.name === "lab") return { state: "worker_offline", worker: { id: "worker_lab", name: "worker-lab" } };
  const worker = { id: "worker_office", name: "worker-office" };
  if (cidr !== "203.0.113.0/25") return { state: "scanned", worker };
  return { state: "guarded", worker, change: { kind: "worker_routed", host: "panoptes-office", interface: "", network: cidr, canAllow: true } };
}

/** What the office's router knows. */
export function sampleOffers({ network, eyes }: { network: Network; eyes: Eye[] }, now: number): RangeOffer[] {
  const eye = eyes.find((e) => e.name === "eye-office")!;
  const space = network.spaces.find((s) => s.name === "main")!;
  const offer = (cidr: string, vlan: number, reach: Attached | Routed, more: Partial<RangeOffer> = {}): RangeOffer => ({
    settings: { ...settings(reach), cidr, eyeId: eye.id, siteId: reach.kind === "routed" ? eye.site.id : "", spaceId: space.id },
    router: { id: "switch_gw", name: "gw-office" },
    interface: `eth1.${vlan}`,
    alias: "",
    vlan,
    vlanName: "",
    addresses: 2 ** (32 - Number(cidr.split("/")[1])),
    eye: { id: eye.id, name: eye.name },
    space,
    chosen: true,
    doubts: [],
    scans: { state: "unknown" },
    ...more,
  });
  return [
    offer("10.0.20.0/24", 20, { ...attached, interface: "vlan20" }, { vlanName: "Cameras" }),
    offer("10.0.30.0/24", 30, { ...routed, anchor: "10.0.30.1" }, { vlanName: "Printers" }),
    offer("10.0.64.0/28", 64, { ...routed, anchor: "10.0.64.1" }, { alias: "Line to the landlord", doubts: ["size"] }),
    offer("10.0.77.0/24", 77, { ...routed, anchor: "10.0.77.1" }, { vlanName: "Building control", dismissed: new Date(now - 9 * day) }),
  ];
}

export function sampleNetwork(now: number, full = false): { network: Network; eyes: Eye[]; visitors: VisitorNetwork[]; wifi: WifiPlace[] } {
  const ago = (ms: number) => new Date(now - ms);
  const [main, guest, lab] = ["main", "guest", "lab"].map((name): Named => ({ id: `aspace_${name}`, name })) as [Named, Named, Named];
  const site = (name: string, space: Named): Site => ({ id: `site_${name.toLowerCase()}`, name, space });
  const [office, warehouse, labSite] = [site("Office", main), site("Warehouse", main), site("Lab", lab)];

  const places = (full ? branches : []).map((b) => ({ at: site(b.site.name, b.space), space: b.space, name: b.eye.name }));

  const healthy: EyeStatus = {
    guard: { state: "ok", problem: "", checked: ago(4 * second), vlanInterfaces: ["vlan10", "vlan40"], managementInterfaces: ["eno1"] },
    collectors: [],
    backlog: { messages: 0, bytes: 0, maxBytes: 512 << 20, dropped: 0, problem: "" },
    conntrack: { entries: 1840, max: 262_144 },
  };
  const eye = (name: string, at: Site, more: Partial<Eye>): Eye => ({
    id: `eye_${name}`,
    name,
    site: { id: at.id, name: at.name },
    routedSpace: at.space,
    routedPacketsPerSecond: 1000,
    state: "online",
    problems: [],
    lastHeard: ago(9 * second),
    enrolled: ago(200 * day),
    ranges: 0,
    version: "0.3.0",
    started: ago(12 * day),
    clockAheadSeconds: 0.02,
    upToDate: true,
    status: healthy,
    speaksForOthers: [],
    ...more,
  });

  const eyes = [
    eye("eye-lab", labSite, {
      state: "offline",
      problems: ["It hasn't been heard from for 3 hours. Nothing is collected at Lab until it's back."],
      lastHeard: ago(3 * hour),
      upToDate: false,
      status: { ...healthy, guard: { ...healthy.guard, checked: ago(3 * hour), vlanInterfaces: [], managementInterfaces: ["enp3s0"] } },
    }),
    eye("eye-office", office, {
      switchLogins: 12,
      speaksForOthers: [{ how: "answers", device: { id: "dev_01", name: "gw-office" }, mac: "00:00:5e:00:53:01", eye: { id: "eye_eye-office", name: "eye-office" }, where: "192.0.2.0/24", addresses: 24, last: ago(20 * minute) }],
    }),
    eye("eye-warehouse", warehouse, {
      state: "degraded",
      problems: ["203.0.113.0/25: the anchor 203.0.113.1 doesn't answer, so the network can't be reached and nothing there counts as gone"],
      clockAheadSeconds: -1.4,
      status: {
        ...healthy,
        guard: { ...healthy.guard, vlanInterfaces: ["eth0.30"], managementInterfaces: ["eth0"] },
        backlog: { messages: 214, bytes: 1_300_000, maxBytes: 512 << 20, oldest: ago(2 * minute), dropped: 0, problem: "" },
      },
    }),
    ...places.map(({ at, name }, i) => eye(name, at, i === 4 ? { state: "offline", problems: [`It hasn't been heard from for 26 hours. Nothing is collected at ${at.name} until it's back.`], lastHeard: ago(26 * hour), upToDate: false } : {})),
    eye("eye-attic", office, { state: "revoked", revoked: ago(30 * day), lastHeard: ago(30 * day), problems: [], status: undefined }),
  ];

  const range = (id: string, cidr: string, eyeName: string, at: Site, space: Named, reach: Attached | Routed, more: Partial<Range> = {}): Range => {
    const by = eyes.find((e) => e.name === eyeName)!;
    const given = { ...settings(reach), cidr, eyeId: by.id, siteId: at.id, spaceId: space.id };
    return {
      id: `range_${id}`,
      settings: given,
      scans: sampleScans(space, given),
      eye: { id: by.id, name: by.name },
      site: { id: at.id, name: at.name },
      space,
      sweepSeconds: 3,
      lastSweep: { finished: ago(11 * minute), lastOk: ago(11 * minute), blanketResponder: false },
      ...more,
    };
  };

  const ranges = [
    range("office", "192.0.2.0/24", "eye-office", office, main, { ...attached, interface: "vlan10" }),
    range("lab", "192.0.2.0/24", "eye-lab", labSite, lab, { ...attached, interface: "enp3s0" }, {
      lastSweep: { finished: ago(3 * hour), lastOk: ago(3 * hour), blanketResponder: false },
    }),
    range("warehouse", "198.51.100.0/24", "eye-warehouse", warehouse, main, { ...attached, interface: "eth0.30" }),
    range("branch", "203.0.113.0/25", "eye-warehouse", warehouse, main, { ...routed, anchor: "203.0.113.1" }, {
      sweepSeconds: 94,
      lastSweep: { finished: ago(8 * minute), problem: "the anchor 203.0.113.1 didn't answer", lastOk: ago(2 * day), blanketResponder: false },
    }),
    range("guest", "203.0.113.0/24", "eye-office", office, guest, { ...attached, interface: "vlan40", sweepMinutes: 60, listen: ["arp", "dhcp"], askMinutes: 0 }),
    ...places.map(({ at, space, name }) => range(at.id, "192.0.2.0/24", name, at, space, { ...attached, interface: "vlan10" })),
    range("office6", "2001:db8:10::/64", "eye-office", office, main, { ...attached, interface: "vlan10", sweepMinutes: 0, refreshMinutes: 0 }, {
      sweepSeconds: 0,
      lastSweep: undefined,
    }),
  ];
  for (const e of eyes) {
    const own = ranges.filter((r) => r.eye.id === e.id);
    e.ranges = own.length;
    if (e.status) e.status = { ...e.status, collectors: own.flatMap((r) => collectors(r, e.state === "offline" ? e.lastHeard!.getTime() : now)) };
  }

  const officeEye = eyes.find((e) => e.name === "eye-office")!;
  // The sign-in server puts who works here and who studies here into different VLANs of one Wi-Fi.
  const leads = (name: string, at: Site, vlan: number, vlanName: string, now: number, learned = true): WifiPlace => ({ name, site: { id: at.id, name: at.name }, vlan, vlanName, now, learned });
  return {
    eyes,
    wifi: [
      leads("Guests", office, 50, "guests", 17),
      { ...leads("Media", office, 0, "", 0), points: 3 },
      leads("Northgate", office, 10, "clients", 41),
      // Somebody had entered it before the sign-ins said it.
      leads("Northgate", office, 10, "clients", 41, false),
      leads("Northgate", office, 20, "students", 212),
      leads("Northgate", warehouse, 70, "clients", 9),
      leads("Scanners", warehouse, 30, "", 12),
      ...(full ? [] : [leads("Workshop", office, 60, "", 0, false), leads("Workshop", warehouse, 61, "tools", 4, false)]),
    ],
    visitors: [{
      id: "visitors_guest", space: guest, cidr: "203.0.113.0/24", vlans: [50], scan: false, askNames: false, marked: ago(80 * day), reviewed: true,
      eyes: [{ id: officeEye.id, name: officeEye.name }], now: 12, week: 118, cameSince: 431,
    }],
    network: {
      sites: [...places.map(({ at }) => at), labSite, office, warehouse].sort((a, b) => a.name.localeCompare(b.name)),
      spaces: [...places.map(({ space }) => space), guest, lab, main].sort((a, b) => a.name.localeCompare(b.name)),
      ranges,
      exclusions: [
        { id: "exclusion_1", cidr: "192.0.2.96/28", reason: "Medical equipment. The vendor forbids scanning it." },
        { id: "exclusion_2", cidr: "192.0.2.250/32", space: main, reason: "Door controller that restarts when it's probed" },
      ],
      owned: [{ cidr: "203.0.113.0/24", note: "Assigned by the provider" }],
      macBlocks: [...builtInBlocks, { prefix: "02:00:5e:10:00:00/28", note: "", builtIn: false }, { prefix: "06:00:5e", note: "Pods of the cluster in the lab", builtIn: false }],
      commonPorts: [builtInPorts, { site: { id: labSite.id, name: labSite.name }, tcp: [22, 80, 443, 3000, 5025, 8000, 8001, 8002, 8003, 9090], udp: [53, 123, 5353], builtIn: false }],
      defaults,
    },
  };
}

function collectors(range: Range, now: number): Collector[] {
  const { reach } = range.settings;
  const one = (method: string, intervalMinutes: number, more: Partial<Collector> = {}): Collector => ({
    method,
    range: { id: range.id, name: range.settings.cidr },
    interface: "",
    state: "ok",
    message: "",
    since: new Date(now - 12 * day),
    lastFinished: new Date(now - Math.min(intervalMinutes / 3, 11) * minute),
    running: false,
    intervalMinutes,
    egress: "",
    ...more,
  });
  if (reach.kind === "routed") {
    return [
      one("ip_sweep", reach.sweepMinutes, {
        state: "error",
        message: `the anchor ${reach.anchor} doesn't answer`,
        since: new Date(now - 2 * day),
        egress: "eth0",
      }),
    ];
  }
  const on = { range: undefined, interface: reach.interface };
  return [
    ...(reach.sweepMinutes ? [one("arp_sweep", reach.sweepMinutes), one("arp_refresh", reach.refreshMinutes)] : [one("ipv6_probe", reach.ipv6ProbeMinutes, on)]),
    ...(reach.sweepMinutes ? reach.listen.slice(0, 6).map((protocol) => one(protocol, 0, { ...on, lastFinished: undefined })) : []),
  ];
}
